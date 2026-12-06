// Copyright (c) 2021 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package whatsmeow implements a client for interacting with the WhatsApp web multidevice API.
package whatsmeow

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.mau.fi/util/exhttp"
	"go.mau.fi/util/exsync"
	"go.mau.fi/util/ptr"
	"go.mau.fi/util/random"
	"golang.org/x/net/proxy"
	"golang.org/x/sync/semaphore"

	"go.mau.fi/whatsmeow/appstate"
	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waWa6"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/socket"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"go.mau.fi/whatsmeow/util/keys"
	waLog "go.mau.fi/whatsmeow/util/log"
)

// EventHandler is a function that can handle events from WhatsApp.
type EventHandler func(evt any)
type EventHandlerWithSuccessStatus func(evt any) bool
type nodeHandler func(ctx context.Context, node *waBinary.Node)

var nextHandlerID uint32

type wrappedEventHandler struct {
	fn EventHandlerWithSuccessStatus
	id uint32
}

type deviceCache struct {
	devices []types.JID
	dhash   string
}

// Client contains everything necessary to connect to and interact with the WhatsApp web API.
type Client struct {
	Store   *store.Device
	Log     waLog.Logger
	recvLog waLog.Logger
	sendLog waLog.Logger

	socket           *socket.NoiseSocket
	socketLock       sync.RWMutex
	socketWait       chan struct{}
	handlerQueueWait chan struct{}

	isLoggedIn            atomic.Bool
	paired                atomic.Bool
	expectedDisconnect    *exsync.Event
	forceAutoReconnect    atomic.Bool
	EnableAutoReconnect   bool
	InitialAutoReconnect  bool
	LastSuccessfulConnect time.Time
	AutoReconnectErrors   int
	// AutoReconnectHook is called when auto-reconnection fails. If the function returns false,
	// the client will not attempt to reconnect. The number of retries can be read from AutoReconnectErrors.
	AutoReconnectHook func(error) bool
	// If SynchronousAck is set, acks for messages will only be sent after all event handlers return.
	SynchronousAck             bool
	EnableDecryptedEventBuffer bool
	lastDecryptedBufferClear   time.Time

	DisableLoginAutoReconnect bool

	sendActiveReceipts atomic.Uint32

	// EmitAppStateEventsOnFullSync can be set to true if you want to get app state events emitted
	// even when re-syncing the whole state.
	EmitAppStateEventsOnFullSync bool
	AppStateDebugLogs            bool

	AutomaticMessageRerequestFromPhone bool
	pendingPhoneRerequests             map[types.MessageID]context.CancelFunc
	pendingPhoneRerequestsLock         sync.RWMutex

	appStateProc     *appstate.Processor
	appStateSyncLock sync.Mutex

	historySyncNotifications        chan *waE2E.HistorySyncNotification
	historySyncHandlerStarted       atomic.Bool
	ManualHistorySyncDownload       bool
	DisableManualHistorySyncReceipt bool

	uploadPreKeysLock sync.Mutex
	lastPreKeyUpload  time.Time
	PreKeysUploaded   *exsync.Event

	mediaConnCache *MediaConn
	mediaConnLock  sync.Mutex

	responseWaiters     map[string]chan<- *waBinary.Node
	responseWaitersLock sync.Mutex

	nodeHandlers      map[string]nodeHandler
	eventHandlers     []wrappedEventHandler
	eventHandlersLock sync.RWMutex

	messageRetries     map[string]int
	messageRetriesLock sync.Mutex
	retrySema          *semaphore.Weighted

	incomingRetryRequestCounter     map[incomingRetryKey]int
	incomingRetryRequestCounterLock sync.Mutex

	appStateKeyRequests     map[string]time.Time
	appStateKeyRequestsLock sync.RWMutex

	messageSendLock sync.Mutex

	tcTokenSenderTS            map[types.JID]time.Time
	tcTokenSenderTSLock        sync.Mutex
	lastTCTokenSenderTSCleanup time.Time
	tcTokenDBPruneLock         sync.Mutex
	lastTCTokenDBPrune         time.Time

	privacySettingsCache atomic.Value

	groupCache           map[types.JID]*groupMetaCache
	groupCacheLock       sync.Mutex
	userDevicesCache     map[types.JID]deviceCache
	userDevicesCacheLock sync.Mutex

	recentMessagesMap  map[recentMessageKey]RecentMessage
	recentMessagesList [recentMessagesSize]recentMessageKey
	recentMessagesPtr  int
	recentMessagesLock sync.RWMutex

	sessionRecreateHistory     map[types.JID]time.Time
	sessionRecreateHistoryLock sync.Mutex
	// GetMessageForRetry is used to find the source message for handling retry receipts
	// when the message is not found in the recently sent message cache.
	// Note: in DMs, the "to" field may be different from what you originally sent to (LID vs phone number),
	// make sure to check both if necessary.
	GetMessageForRetry func(requester, to types.JID, id types.MessageID) *waE2E.Message
	// PreRetryCallback is called before a retry receipt is accepted.
	// If it returns false, the accepting will be cancelled and the retry receipt will be ignored.
	PreRetryCallback func(receipt *events.Receipt, id types.MessageID, retryCount int, msg *waE2E.Message) bool
	// Should whatsmeow store recently sent messages in the database so that retry receipts can be accepted
	// even if the process is restarted? If false, only the in-memory cache and GetMessageForRetry will be used.
	UseRetryMessageStore bool
	lastRetryStoreClear  time.Time

	// Mobile registration state (primary device via SMS/code)
	mobileRegistrationLock     sync.Mutex
	mobileRegistration         *MobileRegistrationClient
	mobileP256PrivateKey       *ecdsa.PrivateKey
	mobileRegistrationEndpoint string

	// MobileProfile overrides the device identity sent during registration.
	MobileProfile MobileProfileConfig

	// PrePairCallback is called before pairing is completed. If it returns false, the pairing will be cancelled and
	// the client will disconnect.
	PrePairCallback func(jid types.JID, platform, businessName string) bool

	// GetClientPayload is called to get the client payload for connecting to the server.
	// This should NOT be used for WhatsApp (to change the OS name, update fields in store.BaseClientPayload directly).
	GetClientPayload func() *waWa6.ClientPayload
	QRClientType     PairClientType

	// Should untrusted identity errors be handled automatically? If true, the stored identity and existing signal
	// sessions will be removed on untrusted identity errors, and an events.IdentityChange will be dispatched.
	// If false, decrypting a message from untrusted devices will fail.
	AutoTrustIdentity bool

	// Should SubscribePresence return an error if no privacy token is stored for the user?
	ErrorOnSubscribePresenceWithoutToken bool

	SendReportingTokens bool

	BackgroundEventCtx context.Context

	phoneLinkingCache    atomic.Pointer[phoneLinkingCache]
	passkeyLinkingCache  atomic.Pointer[passkeyLinkingCache]
	passkeyHandoffKey    atomic.Pointer[passkeyHandoffKey]
	passkeySkipHandoffUX atomic.Bool

	uniqueID  string
	idCounter atomic.Uint64

	serverTimeOffset atomic.Int64

	mediaHTTP     *http.Client
	websocketHTTP *http.Client
	preLoginHTTP  *http.Client

	// This field changes the client to act like a Messenger client instead of a WhatsApp one.
	//
	// Note that you cannot use a Messenger account just by setting this field, you must use a
	// separate library for all the non-e2ee-related stuff like logging in.
	// The library is currently embedded in mautrix-meta (https://github.com/mautrix/meta), but may be separated later.
	MessengerConfig *MessengerConfig
	RefreshCAT      func(context.Context) error
	// The user agent to use (for non-Messenger connections).
	UserAgent        string
	WebSocketHeaders http.Header
}

type groupMetaCache struct {
	AddressingMode             types.AddressingMode
	CommunityAnnouncementGroup bool
	Members                    []types.JID
}

type MessengerConfig struct {
	UserAgent    string
	BaseURL      string
	WebsocketURL string
}

// Size of buffer for the channel that all incoming XML nodes go through.
// In general it shouldn't go past a few buffered messages, but the channel is big to be safe.
const handlerQueueSize = 2048

// NewClient initializes a new WhatsApp web client.
//
// The logger can be nil, it will default to a no-op logger.
//
// The device store must be set. A default SQL-backed implementation is available in the store/sqlstore package.
//
//	container, err := sqlstore.New(context.Background(), "sqlite3", "file:yoursqlitefile.db?_foreign_keys=on", nil)
//	if err != nil {
//		panic(err)
//	}
//	// If you want multiple sessions, remember their JIDs and use .GetDevice(jid) or .GetAllDevices() instead.
//	deviceStore, err := container.GetFirstDevice()
//	if err != nil {
//		panic(err)
//	}
//	client := whatsmeow.NewClient(deviceStore, nil)
func NewClient(deviceStore *store.Device, log waLog.Logger) *Client {
	if log == nil {
		log = waLog.Noop
	}
	uniqueIDPrefix := random.Bytes(2)
	baseHTTPClient := &http.Client{
		Transport: (http.DefaultTransport.(*http.Transport)).Clone(),
	}
	cli := &Client{
		mediaHTTP:          ptr.Clone(baseHTTPClient),
		websocketHTTP:      ptr.Clone(baseHTTPClient),
		preLoginHTTP:       ptr.Clone(baseHTTPClient),
		Store:              deviceStore,
		Log:                log,
		recvLog:            log.Sub("Recv"),
		sendLog:            log.Sub("Send"),
		uniqueID:           fmt.Sprintf("%d.%d-", uniqueIDPrefix[0], uniqueIDPrefix[1]),
		responseWaiters:    make(map[string]chan<- *waBinary.Node),
		eventHandlers:      make([]wrappedEventHandler, 0, 1),
		messageRetries:     make(map[string]int),
		appStateProc:       appstate.NewProcessor(deviceStore, log.Sub("AppState")),
		socketWait:         make(chan struct{}),
		expectedDisconnect: exsync.NewEvent(),
		PreKeysUploaded:    exsync.NewEvent(),

		incomingRetryRequestCounter: make(map[incomingRetryKey]int),

		historySyncNotifications: make(chan *waE2E.HistorySyncNotification, 32),

		tcTokenSenderTS:  make(map[types.JID]time.Time),
		groupCache:       make(map[types.JID]*groupMetaCache),
		userDevicesCache: make(map[types.JID]deviceCache),

		recentMessagesMap:      make(map[recentMessageKey]RecentMessage, recentMessagesSize),
		sessionRecreateHistory: make(map[types.JID]time.Time),
		GetMessageForRetry:     func(requester, to types.JID, id types.MessageID) *waE2E.Message { return nil },
		appStateKeyRequests:    make(map[string]time.Time),

		pendingPhoneRerequests: make(map[types.MessageID]context.CancelFunc),

		EnableAutoReconnect: true,
		AutoTrustIdentity:   true,

		BackgroundEventCtx: context.Background(),

		UserAgent:        "",
		WebSocketHeaders: http.Header{},
	}
	cli.paired.Store(deviceStore.ID != nil)
	cli.nodeHandlers = map[string]nodeHandler{
		"message":      cli.handleEncryptedMessage,
		"status":       cli.handleUnencryptedMessage,
		"appdata":      cli.handleEncryptedMessage,
		"receipt":      cli.handleReceipt,
		"call":         cli.handleCallEvent,
		"chatstate":    cli.handleChatState,
		"presence":     cli.handlePresence,
		"notification": cli.handleNotification,
		"success":      cli.handleConnectSuccess,
		"failure":      cli.handleConnectFailure,
		"stream:error": cli.handleStreamError,
		"iq":           cli.handleIQ,
		"ib":           cli.handleIB,
		// Apparently there's also an <error> node which can have a code=479 and means "Invalid stanza sent (smax-invalid)"
	}
	return cli
}

// SetProxyAddress is a helper method that parses a URL string and calls SetProxy or SetSOCKSProxy based on the URL scheme.
//
// Returns an error if url.Parse fails to parse the given address.
func (cli *Client) SetProxyAddress(addr string, opts ...SetProxyOptions) error {
	if addr == "" {
		cli.SetProxy(nil, opts...)
		return nil
	}
	parsed, err := url.Parse(addr)
	if err != nil {
		return err
	}
	if parsed.Scheme == "http" || parsed.Scheme == "https" {
		cli.SetProxy(http.ProxyURL(parsed), opts...)
	} else if parsed.Scheme == "socks5" {
		px, err := proxy.FromURL(parsed, &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		})
		if err != nil {
			return err
		}
		cli.SetSOCKSProxy(px, opts...)
	} else {
		return fmt.Errorf("unsupported proxy scheme %q", parsed.Scheme)
	}
	return nil
}

type Proxy = func(*http.Request) (*url.URL, error)

// SetProxy sets a HTTP proxy to use for WhatsApp web websocket connections and media uploads/downloads.
//
// Must be called before Connect() to take effect in the websocket connection.
// If you want to change the proxy after connecting, you must call Disconnect() and then Connect() again manually.
//
// By default, the client will find the proxy from the https_proxy environment variable like Go's net/http does.
//
// To disable reading proxy info from environment variables, explicitly set the proxy to nil:
//
//	cli.SetProxy(nil)
//
// To use a different proxy for the websocket and media, pass a function that checks the request path or headers:
//
//	cli.SetProxy(func(r *http.Request) (*url.URL, error) {
//		if r.URL.Host == "web.whatsapp.com" && r.URL.Path == "/ws/chat" {
//			return websocketProxyURL, nil
//		} else {
//			return mediaProxyURL, nil
//		}
//	})
func (cli *Client) SetProxy(proxy Proxy, opts ...SetProxyOptions) {
	var opt SetProxyOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	transport := (http.DefaultTransport.(*http.Transport)).Clone()
	transport.Proxy = proxy
	cli.setTransport(transport, opt)
}

type SetProxyOptions struct {
	// If NoWebsocket is true, the proxy won't be used for the websocket
	NoWebsocket bool
	// If OnlyLogin is true, the proxy will be used for the pre-login websocket, but not the post-login one
	OnlyLogin bool
	// If NoMedia is true, the proxy won't be used for media uploads/downloads
	NoMedia bool
}

// SetSOCKSProxy sets a SOCKS5 proxy to use for WhatsApp web websocket connections and media uploads/downloads.
//
// Same details as SetProxy apply, but using a different proxy for the websocket and media is not currently supported.
func (cli *Client) SetSOCKSProxy(px proxy.Dialer, opts ...SetProxyOptions) {
	var opt SetProxyOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	transport := (http.DefaultTransport.(*http.Transport)).Clone()
	pxc := px.(proxy.ContextDialer)
	transport.DialContext = pxc.DialContext
	cli.setTransport(transport, opt)
}

func (cli *Client) setTransport(transport *http.Transport, opt SetProxyOptions) {
	if !opt.NoWebsocket {
		cli.preLoginHTTP.Transport = transport
		if !opt.OnlyLogin {
			cli.websocketHTTP.Transport = transport
		}
	}
	if !opt.NoMedia {
		cli.mediaHTTP.Transport = transport
	}
}

// SetMediaHTTPClient sets the HTTP client used to download media.
// This will overwrite any set proxy calls.
func (cli *Client) SetMediaHTTPClient(h *http.Client) {
	cli.mediaHTTP = h
}

// SetWebsocketHTTPClient sets the HTTP client used to establish the websocket connection for logged-in sessions.
// This will overwrite any set proxy calls.
func (cli *Client) SetWebsocketHTTPClient(h *http.Client) {
	cli.websocketHTTP = h
}

// SetPreLoginHTTPClient sets the HTTP client used to establish the websocket connection before login.
// This will overwrite any set proxy calls.
func (cli *Client) SetPreLoginHTTPClient(h *http.Client) {
	cli.preLoginHTTP = h
}

// SetMaxParallelRetryReceiptHandling sets how many retry receipts can be handled in parallel.
// Defaults to unlimited. This should only be set before connecting, changing it afterwards can cause data races.
func (cli *Client) SetMaxParallelRetryReceiptHandling(n int64) {
	if n <= 0 {
		cli.retrySema = nil
	} else {
		cli.retrySema = semaphore.NewWeighted(n)
	}
}

func (cli *Client) getSocketWaitChan() <-chan struct{} {
	cli.socketLock.RLock()
	ch := cli.socketWait
	cli.socketLock.RUnlock()
	return ch
}

func (cli *Client) closeSocketWaitChan() {
	cli.socketLock.Lock()
	close(cli.socketWait)
	cli.socketWait = make(chan struct{})
	cli.socketLock.Unlock()
}

func (cli *Client) getOwnID() types.JID {
	if cli == nil {
		return types.EmptyJID
	}
	return cli.Store.GetJID()
}

func (cli *Client) getOwnLID() types.JID {
	if cli == nil {
		return types.EmptyJID
	}
	return cli.Store.GetLID()
}

func (cli *Client) getUserAgent() string {
	if cli.MessengerConfig != nil {
		return cli.MessengerConfig.UserAgent
	}
	return cli.UserAgent
}

func (cli *Client) WaitForConnection(timeout time.Duration) bool {
	if cli == nil {
		return false
	}
	timeoutChan := time.After(timeout)
	cli.socketLock.RLock()
	for cli.socket == nil || !cli.socket.IsConnected() || !cli.IsLoggedIn() {
		ch := cli.socketWait
		cli.socketLock.RUnlock()
		select {
		case <-ch:
		case <-timeoutChan:
			return false
		case <-cli.expectedDisconnect.GetChan():
			return false
		}
		cli.socketLock.RLock()
	}
	cli.socketLock.RUnlock()
	return true
}

// Connect connects the client to the WhatsApp web websocket. After connection, it will either
// authenticate if there's data in the device store, or emit a QREvent to set up a new link.
func (cli *Client) Connect() error {
	return cli.ConnectContext(cli.BackgroundEventCtx)
}

func isRetryableConnectError(err error) bool {
	if exhttp.IsNetworkError(err) {
		return true
	}

	var statusErr socket.ErrWithStatusCode
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode {
		case 408, 500, 501, 502, 503, 504:
			return true
		default:
			return false
		}
	}

	return errors.Is(err, socket.ErrDialFailed)
}

func (cli *Client) ConnectContext(ctx context.Context) error {
	if cli == nil {
		return ErrClientIsNil
	}

	cli.socketLock.Lock()
	defer cli.socketLock.Unlock()

	err := cli.unlockedConnect(ctx)
	if isRetryableConnectError(err) && cli.InitialAutoReconnect && cli.EnableAutoReconnect {
		cli.Log.Errorf("Initial connection failed but reconnecting in background (%v)", err)
		go cli.dispatchEvent(&events.Disconnected{})
		go cli.autoReconnect(ctx)
		return nil
	}
	return err
}

func (cli *Client) connect(ctx context.Context) error {
	cli.socketLock.Lock()
	defer cli.socketLock.Unlock()

	return cli.unlockedConnect(ctx)
}

func (cli *Client) unlockedConnect(ctx context.Context) error {
	if cli.Store.Deleted {
		return store.ErrDeviceDeleted
	}
	if cli.Store.Mobile && cli.Store.ID == nil {
		return fmt.Errorf("mobile device must complete phone registration before connecting")
	}
	if cli.socket != nil {
		if !cli.socket.IsConnected() {
			cli.unlockedDisconnect()
		} else {
			return ErrAlreadyConnected
		}
	}

	cli.resetExpectedDisconnect()
	client := cli.websocketHTTP
	if cli.Store.ID == nil {
		client = cli.preLoginHTTP
	}
	fs := socket.NewFrameSocket(cli.Log.Sub("Socket"), client)
	if userAgent := cli.getUserAgent(); userAgent != "" {
		fs.HTTPHeaders.Set("User-Agent", userAgent)
	}
	if cli.MessengerConfig != nil {
		fs.URL = cli.MessengerConfig.WebsocketURL
		fs.HTTPHeaders.Set("Origin", cli.MessengerConfig.BaseURL)
	}
	if cli.Store.Mobile {
		fs.URL = "tcp://g.whatsapp.net:443"
		fs.Header = socket.WAMobileConnHeader
	}
	maps.Copy(fs.HTTPHeaders, cli.WebSocketHeaders)
	var queue chan *waBinary.Node
	if err := fs.Connect(ctx); err != nil {
		fs.Close(0)
		return err
	} else if queue, err = cli.doHandshake(fs, *keys.NewKeyPair()); err != nil {
		fs.Close(0)
		return fmt.Errorf("noise handshake failed: %w", err)
	}
	closeWait := make(chan struct{})
	cli.handlerQueueWait = closeWait
	go cli.keepAliveLoop(ctx, fs.Context())
	go cli.handlerQueueLoop(ctx, fs.Context(), queue, closeWait)
	return nil
}

// IsLoggedIn returns true after the client is successfully connected and authenticated on WhatsApp.
func (cli *Client) IsLoggedIn() bool {
	return cli != nil && cli.isLoggedIn.Load()
}

func (cli *Client) onDisconnect(ctx context.Context, ns *socket.NoiseSocket, remote bool) {
	ns.Stop(false, false)
	cli.socketLock.Lock()
	defer cli.socketLock.Unlock()
	if cli.socket == ns {
		cli.socket = nil
		cli.clearResponseWaiters(xmlStreamEndNode)
		if !cli.isExpectedDisconnect() && (cli.forceAutoReconnect.Swap(false) || remote) {
			cli.Log.Debugf("Emitting Disconnected event")
			go cli.dispatchEvent(&events.Disconnected{})
			go cli.autoReconnect(ctx)
		} else if remote {
			cli.Log.Debugf("OnDisconnect() called, but it was expected, so not emitting event")
		} else {
			cli.Log.Debugf("OnDisconnect() called after manual disconnection")
		}
	} else {
		cli.Log.Debugf("Ignoring OnDisconnect on different socket")
	}
}

func (cli *Client) expectDisconnect() {
	cli.forceAutoReconnect.Store(false)
	cli.expectedDisconnect.Set()
}

func (cli *Client) resetExpectedDisconnect() {
	cli.forceAutoReconnect.Store(false)
	cli.expectedDisconnect.Clear()
}

func (cli *Client) isExpectedDisconnect() bool {
	return cli.expectedDisconnect.IsSet()
}

func (cli *Client) autoReconnect(ctx context.Context) {
	if !cli.EnableAutoReconnect || cli.Store.ID == nil {
		return
	}
	// TODO wait for handler queue to close here?
	for {
		autoReconnectDelay := time.Duration(cli.AutoReconnectErrors) * 2 * time.Second
		cli.Log.Debugf("Automatically reconnecting after %v", autoReconnectDelay)
		cli.AutoReconnectErrors++
		if cli.expectedDisconnect.WaitTimeoutCtx(ctx, autoReconnectDelay) == nil {
			cli.Log.Debugf("Cancelling automatic reconnect due to expected disconnect")
			return
		} else if ctx.Err() != nil {
			cli.Log.Debugf("Cancelling automatic reconnect due to context cancellation")
			return
		}
		err := cli.connect(ctx)
		if errors.Is(err, ErrAlreadyConnected) {
			cli.Log.Debugf("Connect() said we're already connected after autoreconnect sleep")
			return
		} else if err != nil {
			if cli.expectedDisconnect.IsSet() {
				cli.Log.Debugf("Autoreconnect failed, but disconnect was expected, not reconnecting")
				return
			}
			cli.Log.Errorf("Error reconnecting after autoreconnect sleep: %v", err)
			if cli.AutoReconnectHook != nil && !cli.AutoReconnectHook(err) {
				cli.Log.Debugf("AutoReconnectHook returned false, not reconnecting")
				return
			}
		} else {
			return
		}
	}
}

// IsConnected checks if the client is connected to the WhatsApp web websocket.
// Note that this doesn't check if the client is authenticated. See the IsLoggedIn field for that.
func (cli *Client) IsConnected() bool {
	if cli == nil {
		return false
	}
	cli.socketLock.RLock()
	connected := cli.socket != nil && cli.socket.IsConnected()
	cli.socketLock.RUnlock()
	return connected
}

// Disconnect disconnects from the WhatsApp web websocket.
//
// This will not emit any events, the Disconnected event is only used when the
// connection is closed by the server or a network error.
func (cli *Client) Disconnect() {
	if cli == nil {
		return
	}
	cli.socketLock.Lock()
	cli.expectDisconnect()
	cli.unlockedDisconnect()
	cli.socketLock.Unlock()
	cli.clearDelayedMessageRequests()
}

// ResetConnection disconnects from the WhatsApp web websocket and forces an automatic reconnection.
// This will not do anything if the socket is already disconnected or if EnableAutoReconnect is false.
func (cli *Client) ResetConnection() {
	if cli == nil {
		return
	}
	cli.socketLock.Lock()
	cli.forceAutoReconnect.Store(true)
	if cli.socket != nil {
		cli.socket.Stop(true, true)
		cli.clearResponseWaiters(xmlStreamEndNode)
	}
	cli.socketLock.Unlock()
}

// Disconnect closes the websocket connection.
func (cli *Client) unlockedDisconnect() {
	if cli.socket != nil {
		cli.socket.Stop(true, false)
		cli.socket = nil
		cli.clearResponseWaiters(xmlStreamEndNode)
	}
	if cli.handlerQueueWait != nil {
		select {
		case <-cli.handlerQueueWait:
			cli.handlerQueueWait = nil
		case <-time.After(5 * time.Second):
			cli.Log.Warnf("Handler queue wait channel not closed after 5 seconds")
		}
	}
}

// Logout sends a request to unlink the device, then disconnects from the websocket and deletes the local device store.
//
// If the logout request fails, the disconnection and local data deletion will not happen either.
// If an error is returned, but you want to force disconnect/clear data, call Client.Disconnect() and Client.Store.Delete() manually.
//
// Note that this will not emit any events. The LoggedOut event is only used for external logouts
// (triggered by the user from the main device or by WhatsApp servers).
func (cli *Client) Logout(ctx context.Context) error {
	if cli == nil {
		return ErrClientIsNil
	} else if cli.MessengerConfig != nil {
		return errors.New("can't logout with Messenger credentials")
	}
	ownID := cli.getOwnID()
	if ownID.IsEmpty() {
		return ErrNotLoggedIn
	}
	_, err := cli.sendIQ(ctx, infoQuery{
		Namespace: "md",
		Type:      "set",
		To:        types.ServerJID,
		Content: []waBinary.Node{{
			Tag: "remove-companion-device",
			Attrs: waBinary.Attrs{
				"jid":    ownID,
				"reason": "user_initiated",
			},
		}},
	})
	if err != nil {
		return fmt.Errorf("error sending logout request: %w", err)
	}
	cli.Disconnect()
	err = cli.Store.Delete(ctx)
	if err != nil {
		return fmt.Errorf("error deleting data from store: %w", err)
	}
	return nil
}

// AddEventHandler registers a new function to receive all events emitted by this client.
//
// The returned integer is the event handler ID, which can be passed to RemoveEventHandler to remove it.
//
// All registered event handlers will receive all events. You should use a type switch statement to
// filter the events you want:
//
//	func myEventHandler(evt any) {
//		switch v := evt.(type) {
//		case *events.Message:
//			fmt.Println("Received a message!")
//		case *events.Receipt:
//			fmt.Println("Received a receipt!")
//		}
//	}
//
// If you want to access the Client instance inside the event handler, the recommended way is to
// wrap the whole handler in another struct:
//
//	type MyClient struct {
//		WAClient *whatsmeow.Client
//		eventHandlerID uint32
//	}
//
//	func (mycli *MyClient) register() {
//		mycli.eventHandlerID = mycli.WAClient.AddEventHandler(mycli.myEventHandler)
//	}
//
//	func (mycli *MyClient) myEventHandler(evt any) {
//		// Handle event and access mycli.WAClient
//	}
func (cli *Client) AddEventHandler(handler EventHandler) uint32 {
	return cli.AddEventHandlerWithSuccessStatus(func(evt any) bool {
		handler(evt)
		return true
	})
}

func (cli *Client) AddEventHandlerWithSuccessStatus(handler EventHandlerWithSuccessStatus) uint32 {
	nextID := atomic.AddUint32(&nextHandlerID, 1)
	cli.eventHandlersLock.Lock()
	cli.eventHandlers = append(cli.eventHandlers, wrappedEventHandler{handler, nextID})
	cli.eventHandlersLock.Unlock()
	return nextID
}

// RemoveEventHandler removes a previously registered event handler function.
// If the function with the given ID is found, this returns true.
//
// N.B. Do not run this directly from an event handler. That would cause a deadlock because the
// event dispatcher holds a read lock on the event handler list, and this method wants a write lock
// on the same list. Instead run it in a goroutine:
//
//	func (mycli *MyClient) myEventHandler(evt any) {
//		if noLongerWantEvents {
//			go mycli.WAClient.RemoveEventHandler(mycli.eventHandlerID)
//		}
//	}
func (cli *Client) RemoveEventHandler(id uint32) bool {
	cli.eventHandlersLock.Lock()
	defer cli.eventHandlersLock.Unlock()
	for index := range cli.eventHandlers {
		if cli.eventHandlers[index].id == id {
			if index == 0 {
				cli.eventHandlers[0].fn = nil
				cli.eventHandlers = cli.eventHandlers[1:]
				return true
			} else if index < len(cli.eventHandlers)-1 {
				copy(cli.eventHandlers[index:], cli.eventHandlers[index+1:])
			}
			cli.eventHandlers[len(cli.eventHandlers)-1].fn = nil
			cli.eventHandlers = cli.eventHandlers[:len(cli.eventHandlers)-1]
			return true
		}
	}
	return false
}

// RemoveEventHandlers removes all event handlers that have been registered with AddEventHandler
func (cli *Client) RemoveEventHandlers() {
	cli.eventHandlersLock.Lock()
	cli.eventHandlers = make([]wrappedEventHandler, 0, 1)
	cli.eventHandlersLock.Unlock()
}

func (cli *Client) makeFrameHandler(queue chan *waBinary.Node) func(ctx context.Context, data []byte) {
	return func(ctx context.Context, data []byte) {
		cli.handleFrame(ctx, data, queue)
	}
}

func (cli *Client) handleFrame(ctx context.Context, data []byte, queue chan *waBinary.Node) {
	decompressed, err := waBinary.Unpack(data)
	if err != nil {
		cli.Log.Warnf("Failed to decompress frame: %v", err)
		cli.Log.Debugf("Errored frame hex: %s", hex.EncodeToString(data))
		return
	}
	node, err := waBinary.Unmarshal(decompressed)
	if err != nil {
		cli.Log.Warnf("Failed to decode node in frame: %v", err)
		cli.Log.Debugf("Errored frame hex: %s", hex.EncodeToString(decompressed))
		return
	}
	cli.recvLog.Debugf("%s", node)
	if node.Tag == "xmlstreamend" {
		if !cli.isExpectedDisconnect() {
			cli.Log.Warnf("Received stream end frame")
		}
		// TODO should we do something else?
	} else if cli.receiveResponse(ctx, node) {
		// handled
	} else if _, ok := cli.nodeHandlers[node.Tag]; ok {
		select {
		case queue <- node:
		case <-ctx.Done():
		default:
			cli.Log.Warnf("Handler queue is full, message ordering is no longer guaranteed")
			go func() {
				select {
				case queue <- node:
				case <-ctx.Done():
				}
			}()
		}
	} else if node.Tag != "ack" {
		cli.Log.Debugf("Didn't handle WhatsApp node %s", node.Tag)
	}
}

func (cli *Client) handlerQueueLoop(evtCtx, connCtx context.Context, queue chan *waBinary.Node, closeWait chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	ticker.Stop()
	cli.Log.Debugf("Starting handler queue loop")
	defer func() {
	Loop:
		for {
			select {
			case node := <-queue:
				// Make sure stream errors are handled even after disconnection so the appropriate auto-reconnect is done.
				// Everything else
				if node.Tag == "stream:error" {
					cli.Log.Debugf("Handling stream:error node in handler queue loop after context cancellation")
					cli.handleStreamError(evtCtx, node)
				}
			default:
				break Loop
			}
		}
		close(closeWait)
	}()
Loop:
	for {
		select {
		case node := <-queue:
			if connCtx.Err() != nil {
				cli.Log.Debugf("Closing handler queue loop before node handling")
				return
			}
			doneChan := make(chan struct{})
			start := time.Now()
			go func() {
				cli.nodeHandlers[node.Tag](evtCtx, node)
				duration := time.Since(start)
				close(doneChan)
				if duration > 5*time.Second {
					cli.Log.Warnf("Node handling took %s for %s", duration, node)
				}
			}()
			ticker.Reset(30 * time.Second)
			for range 10 {
				select {
				case <-doneChan:
					ticker.Stop()
					continue Loop
				case <-connCtx.Done():
					ticker.Stop()
					cli.Log.Warnf("Closing handler queue loop in the middle of handling %s", node)
					return
				case <-ticker.C:
					cli.Log.Warnf("Node handling is taking long for %s (started %s ago)", node, time.Since(start))
				}
			}
			cli.Log.Warnf("Continuing handling of %s in background as it's taking too long", node)
			ticker.Stop()
		case <-connCtx.Done():
			cli.Log.Debugf("Closing handler queue loop")
			return
		}
	}
}

func (cli *Client) sendNodeAndGetData(ctx context.Context, node waBinary.Node) ([]byte, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	cli.socketLock.RLock()
	sock := cli.socket
	cli.socketLock.RUnlock()
	if sock == nil {
		return nil, ErrNotConnected
	}

	payload, err := waBinary.Marshal(node)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal node: %w", err)
	}

	cli.sendLog.Debugf("%s", &node)
	return payload, sock.SendFrame(ctx, payload)
}

func (cli *Client) sendNode(ctx context.Context, node waBinary.Node) error {
	_, err := cli.sendNodeAndGetData(ctx, node)
	return err
}

func (cli *Client) dispatchEvent(evt any) (handlerFailed bool) {
	cli.eventHandlersLock.RLock()
	defer func() {
		cli.eventHandlersLock.RUnlock()
		err := recover()
		if err != nil {
			cli.Log.Errorf("Event handler panicked while handling a %T: %v\n%s", evt, err, debug.Stack())
		}
	}()
	for _, handler := range cli.eventHandlers {
		if !handler.fn(evt) {
			return true
		}
	}
	return false
}

// ParseWebMessage parses a WebMessageInfo object into *events.Message to match what real-time messages have.
//
// The chat JID can be found in the Conversation data:
//
//	chatJID, err := types.ParseJID(conv.GetId())
//	for _, historyMsg := range conv.GetMessages() {
//		evt, err := cli.ParseWebMessage(chatJID, historyMsg.GetMessage())
//		yourNormalEventHandler(evt)
//	}
func (cli *Client) ParseWebMessage(chatJID types.JID, webMsg *waWeb.WebMessageInfo) (*events.Message, error) {
	var err error
	if chatJID.IsEmpty() {
		chatJID, err = types.ParseJID(webMsg.GetKey().GetRemoteJID())
		if err != nil {
			return nil, fmt.Errorf("no chat JID provided and failed to parse remote JID: %w", err)
		}
	}
	info := types.MessageInfo{
		MessageSource: types.MessageSource{
			Chat:     chatJID,
			IsFromMe: webMsg.GetKey().GetFromMe(),
			IsGroup:  chatJID.Server == types.GroupServer,
		},
		ID:        webMsg.GetKey().GetID(),
		PushName:  webMsg.GetPushName(),
		Timestamp: time.Unix(int64(webMsg.GetMessageTimestamp()), 0),
	}
	if info.IsFromMe {
		if webMsg.GetOriginalSelfAuthorUserJIDString() != "" {
			info.Sender, err = types.ParseJID(webMsg.GetOriginalSelfAuthorUserJIDString())
		} else {
			if info.Chat.Server == types.HiddenUserServer {
				info.Sender = cli.getOwnLID().ToNonAD()
			} else {
				info.Sender = cli.getOwnID().ToNonAD()
			}
			if info.Sender.IsEmpty() {
				return nil, ErrNotLoggedIn
			}
		}
	} else if chatJID.Server == types.DefaultUserServer || chatJID.Server == types.HiddenUserServer || chatJID.Server == types.NewsletterServer {
		info.Sender = chatJID
	} else if webMsg.GetParticipant() != "" {
		info.Sender, err = types.ParseJID(webMsg.GetParticipant())
	} else if webMsg.GetKey().GetParticipant() != "" {
		info.Sender, err = types.ParseJID(webMsg.GetKey().GetParticipant())
	} else {
		return nil, fmt.Errorf("couldn't find sender of message %s", info.ID)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse sender of message %s: %v", info.ID, err)
	}
	if pk := webMsg.GetCommentMetadata().GetCommentParentKey(); pk != nil {
		info.MsgMetaInfo.ThreadMessageID = pk.GetID()
		info.MsgMetaInfo.ThreadMessageSenderJID, _ = types.ParseJID(pk.GetParticipant())
	}
	evt := &events.Message{
		RawMessage:   webMsg.GetMessage(),
		SourceWebMsg: webMsg,
		Info:         info,
	}
	evt.UnwrapRaw()
	if evt.Message.GetProtocolMessage().GetType() == waE2E.ProtocolMessage_MESSAGE_EDIT {
		evt.Info.ID = evt.Message.GetProtocolMessage().GetKey().GetID()
		evt.Message = evt.Message.GetProtocolMessage().GetEditedMessage()
	}
	return evt, nil
}

func (cli *Client) StoreLIDPNMapping(ctx context.Context, first, second types.JID) {
	var lid, pn types.JID
	if first.Server == types.HiddenUserServer && second.Server == types.DefaultUserServer {
		lid = first
		pn = second
	} else if first.Server == types.DefaultUserServer && second.Server == types.HiddenUserServer {
		lid = second
		pn = first
	} else {
		return
	}
	err := cli.Store.LIDs.PutLIDMapping(ctx, lid, pn)
	if err != nil {
		cli.Log.Errorf("Failed to store LID-PN mapping for %s -> %s: %v", lid, pn, err)
	}
}

const unifiedOffset = 3 * 24 * time.Hour
const week = 7 * 24 * time.Hour

func (cli *Client) getUnifiedSessionID() string {
	unifiedTS := time.Now().
		Add(time.Duration(cli.serverTimeOffset.Load())).
		Add(unifiedOffset)
	unifiedID := unifiedTS.UnixMilli() % week.Milliseconds()
	return strconv.FormatInt(unifiedID, 10)
}

func (cli *Client) sendUnifiedSession() {
	if cli == nil {
		return
	}

	node := waBinary.Node{
		Tag:   "ib",
		Attrs: waBinary.Attrs{},
		Content: []waBinary.Node{{
			Tag: "unified_session",
			Attrs: waBinary.Attrs{
				"id": cli.getUnifiedSessionID(),
			},
		}},
	}

	err := cli.sendNode(cli.BackgroundEventCtx, node)
	if err != nil {
		cli.Log.Debugf("Failed to send unified_session telemetry: %v", err)
	}
}

// SetMobileRegistrationEndpoint overrides the registration endpoint.
// This should only be used in tests.
func (cli *Client) SetMobileRegistrationEndpoint(endpoint string) {
	cli.mobileRegistrationLock.Lock()
	defer cli.mobileRegistrationLock.Unlock()
	cli.mobileRegistrationEndpoint = endpoint
	if cli.mobileRegistration != nil {
		cli.mobileRegistration.SetEndpoint(endpoint)
	}
}

// newMobileAttempt builds the state and HTTP client that /exist, /code and
// /register share. It persists nothing: whether this becomes an attempt that has
// to be resumed afterwards is the caller's decision, and a probe must not create
// one by accident.
func (cli *Client) newMobileAttempt(phone string) (*MobileRegistrationClient, string, error) {
	cc, national, err := SplitMobileNumber(phone)
	if err != nil {
		return nil, "", err
	}

	profile := cli.MobileProfile
	if profile.Version == "" {
		profile = DefaultMobileProfile()
	}
	state, err := GenerateMobileRegistrationState(cc, national, profile.Version, profile.OSVersion, profile.Model, profile.Manufacturer)
	if err != nil {
		return nil, "", err
	}
	state.Platform = profile.OS
	if state.Platform == "" {
		state.Platform = "ios"
	}
	if profile.AndroidTokenMaterial != nil {
		state.AndroidSecretKey = profile.AndroidTokenMaterial.SecretKey
		state.AndroidCertificates = profile.AndroidTokenMaterial.Certificates
		state.AndroidClassesDexMD5 = profile.AndroidTokenMaterial.ClassesDexMD5
	}
	// Fail before any network call: an Android attempt without APK material would
	// be answered bad_token, and that costs a real attempt.
	if state.Platform == "android" {
		if _, err = (&AndroidTokenMaterial{SecretKey: state.AndroidSecretKey,
			Certificates: state.AndroidCertificates, ClassesDexMD5: state.AndroidClassesDexMD5}).
			AndroidToken(national); err != nil {
			return nil, "", fmt.Errorf("android profile needs APK token material: %w", err)
		}
	}
	state.LocaleLanguage, state.LocaleCountry, state.SIMMCC, state.SIMMNC = ResolveMobileLocale(
		cc, profile.LocaleLanguage, profile.LocaleCountry, profile.SIMMCC, profile.SIMMNC)
	cli.Log.Infof("Mobile profile: %s %s %s (%s/%s) %s, cc=%s sim=%s/%s",
		state.Platform, state.Manufacturer, state.Model, state.Version, state.OSVersion,
		state.LocaleCountry, cc, state.SIMMCC, state.SIMMNC)
	p256Priv, err := state.P256Signer()
	if err != nil {
		return nil, "", err
	}

	client := NewMobileRegistrationClient(state, p256Priv)
	client.HTTPClient = cli.preLoginHTTP
	if cli.mobileRegistrationEndpoint != "" {
		client.SetEndpoint(cli.mobileRegistrationEndpoint)
	}
	return client, cc + national, nil
}

// ProbeRegistration reads /exist for a number and reports what the server said
// about every delivery channel, without asking for a code. It costs no attempt,
// persists nothing and leaves no pending registration behind, so it is safe to
// call to decide which channels to offer.
//
// The summary is deliberately not a verdict on which channel works. /exist cannot
// support that question: a number with no account and a number that already has
// one came back nearly identical when measured. What the reply does give is the
// server's raw signals, a real cooldown for any channel that has one, which
// channels this build cannot request at all, and a default worth trying first.
func (cli *Client) ProbeRegistration(ctx context.Context, phone string) (*RegistrationEligibility, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return nil, errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()

	// Nothing to probe for a number this device has already registered: the reply
	// would describe a different account than the one being set up.
	if cli.Store != nil && cli.Store.ID != nil {
		return nil, ErrMobileAlreadyRegistered
	}

	client, _, err := cli.newMobileAttempt(phone)
	if err != nil {
		return nil, err
	}

	// The official app walks the onboarding funnel before /exist, and the server
	// expects to have seen those requests.
	if err := client.RunOnboardingFunnel(ctx); err != nil {
		cli.Log.Warnf("Mobile onboarding funnel failed: %v", err)
	}

	resp, err := client.CheckExists(ctx)
	if resp == nil {
		// Nothing came back to summarise: a transport or parse failure, which is
		// distinct from the server having answered and refused.
		return nil, err
	}
	if err != nil {
		// A parsed reply is the answer, not a failure of this call. reason=blocked
		// and temporarily_unavailable are exactly what the caller needs to see, and
		// the summary carries them. Logging keeps the refusal from passing silently.
		cli.Log.Warnf("/exist refused: %v", err)
	}
	return resp.Eligibility(), nil
}

// RequestMobileCode starts primary device registration for a phone number.
// It creates a registration identity, persists it to the store, checks eligibility via /exist,
// and requests a verification code via /code. The code is delivered out-of-band (SMS, voice, email_otp, wa_old).
// The method can be "sms", "voice", "email_otp", "wa_old", or empty to auto-select based on /exist.
// Returns the server response with delivery method, length, and retry times.
// The returned code must be passed to RegisterMobile to complete registration.
func (cli *Client) RequestMobileCode(ctx context.Context, phone, method string) (*MobileRegistrationResponse, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return nil, errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()

	if cli.Store == nil || cli.Store.Container == nil {
		return nil, errors.New("device store does not support mobile registration persistence")
	}
	if cli.Store.ID != nil {
		return nil, ErrMobileAlreadyRegistered
	}

	client, phoneNorm, err := cli.newMobileAttempt(phone)
	if err != nil {
		return nil, err
	}
	// The resume and register paths sign with this key, so it has to outlive this
	// call even though the state itself is persisted separately.
	cli.mobileP256PrivateKey = client.P256PrivateKey

	pendingStore, ok := cli.Store.Container.(store.DeviceContainer)
	if !ok {
		return nil, errors.New("device store does not support mobile registration persistence")
	}
	if pending, _ := pendingStore.GetPendingMobileRegistration(ctx, phoneNorm); pending != nil {
		return nil, ErrMobileAlreadyPending
	}

	client.State.Progress = &MobileRegistrationStatus{
		Phone:         phoneNorm,
		Stage:         MobileRegistrationChannels,
		CodeAttempted: true,
	}
	// The row means "an OTP is on its way". Nothing between here and a sent code
	// makes that true, so the intention to send is persisted first and the attempt
	// is only considered started once a reply is recorded.
	snapshot, err := client.State.Snapshot()
	if err != nil {
		return nil, err
	}
	if err = pendingStore.PutPendingMobileRegistration(ctx, phoneNorm, snapshot); err != nil {
		return nil, err
	}

	// Method selection: an explicit choice wins and goes straight to /code, as the
	// reference's --request-code does. Only an empty method needs /exist, and with
	// it the pre-number/enter-number screens.
	m := strings.TrimSpace(method)
	if m == "" {
		if err = client.RunOnboardingFunnel(ctx); err != nil {
			cli.Log.Warnf("Mobile onboarding funnel failed: %v", err)
		}
		existResp, existErr := client.CheckExists(ctx)
		if existErr != nil {
			return existResp, existErr
		}
		m = existResp.PickMethod()
		if m == "" {
			m = "sms"
		}
	}
	method = m

	// The verify_<method> screen immediately before /code is what the reference
	// sends on the successful path. It is best-effort and must not block /code.
	if err = client.RunCodeFunnel(ctx, method); err != nil {
		cli.Log.Warnf("Mobile code funnel failed: %v", err)
	}

	// Store the client before requesting: the code call itself is journaled, and
	// the response is recorded against this client.
	cli.mobileRegistration = client

	codeResp, err := cli.mobileOperation(ctx, "/code", method, func() (*MobileRegistrationResponse, error) {
		return client.RequestCode(ctx, method)
	})

	// mobileOperation records the outcome before returning, so the stage read here is
	// settled. The pending row is the whole record the panel rebuilds from, so it
	// survives every stage the user can still act on — a code on its way, a cooldown,
	// a channel the server would not route, a PIN or a date of birth it wants. It is
	// dropped only when the attempt is finished and a new one is the only way forward:
	// registered, blocked, a captcha this build cannot solve, or a dropped connection
	// that left the outcome unknown.
	stage := client.State.Progress.Stage
	if stage != MobileRegistrationWaitingCode && stage != MobileRegistrationUnknown &&
		stage != MobileRegistrationChannels && stage != MobileRegistrationWaitingPIN &&
		stage != MobileRegistrationWaitingConsent {
		_ = pendingStore.DeletePendingMobileRegistration(ctx, phoneNorm)
		cli.mobileRegistration = nil
	}
	if err != nil {
		return codeResp, err
	}

	cli.dispatchEvent(&events.MobileCodeRequested{
		Phone:      phoneNorm,
		Method:     codeResp.Method,
		Length:     codeResp.Length,
		RetryAfter: codeResp.RetryAfter,
	})

	return codeResp, nil
}

// ResumeMobileRegistration loads a pending registration from the store without making network requests.
// Call this after restarting the app, then call RegisterMobile with the received OTP.
// HTTP client, endpoint, and P-256 key must be configured before calling (they're not persisted).
func (cli *Client) ResumeMobileRegistration(ctx context.Context, phone string) error {
	if cli == nil {
		return ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()

	if cli.Store == nil || cli.Store.Container == nil {
		return errors.New("device store does not support mobile registration")
	}
	if cli.Store.ID != nil {
		return ErrMobileAlreadyRegistered
	}
	cc, national, err := SplitMobileNumber(phone)
	if err != nil {
		return err
	}
	phoneNorm := cc + national
	if cli.mobileRegistration != nil {
		state := cli.mobileRegistration.State
		if state.CountryCode+state.NationalNumber == phoneNorm {
			return nil
		}
		return errors.New("mobile registration already in progress for another phone")
	}

	pendingStore, ok := cli.Store.Container.(store.DeviceContainer)
	if !ok {
		return errors.New("device store does not support mobile registration persistence")
	}
	snapshot, err := pendingStore.GetPendingMobileRegistration(ctx, phoneNorm)
	if err != nil {
		return err
	}
	if snapshot == nil {
		return errors.New("no pending mobile registration for this number")
	}

	state, err := RestoreMobileRegistrationState(snapshot)
	if err != nil {
		return err
	}
	if state.CountryCode+state.NationalNumber != phoneNorm {
		return errors.New("pending registration phone mismatch")
	}

	// P-256 key is part of the persisted snapshot
	p256Priv, err := state.P256Signer()
	if err != nil {
		return err
	}
	cli.mobileP256PrivateKey = p256Priv

	// An attempt whose outcome was never recorded must not be resumed by sending
	// again: the earlier request may still have reached WhatsApp. A stage that was
	// recorded is the real position in the flow and is kept as it is.
	if state.Progress == nil {
		state.Progress = &MobileRegistrationStatus{
			Phone:         phoneNorm,
			Stage:         MobileRegistrationUnknown,
			CodeAttempted: state.P256PrivateKey != nil,
		}
	} else {
		state.Progress.Phone = phoneNorm
		if state.Progress.Stage == "" {
			state.Progress.Stage = MobileRegistrationUnknown
		}
	}

	client := NewMobileRegistrationClient(state, p256Priv)
	client.HTTPClient = cli.preLoginHTTP
	if cli.mobileRegistrationEndpoint != "" {
		client.SetEndpoint(cli.mobileRegistrationEndpoint)
	}
	cli.mobileRegistration = client
	return nil
}

// DiscardMobileRegistration throws away a pending attempt for a phone number, so
// the next RequestMobileCode starts a new one with fresh keys.
//
// The pending row is what makes a second attempt with the same number fail with
// ErrMobileAlreadyPending. It is worth keeping when an OTP is on its way, and
// worth dropping when the attempt is dead: a number the server has blocked, a
// delivery that never arrived, a build that no longer matches. Without this the
// only way out is deleting the database and losing every other session in it.
func (cli *Client) DiscardMobileRegistration(ctx context.Context, phone string) error {
	if cli == nil {
		return ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()

	if cli.Store == nil || cli.Store.ID != nil {
		return ErrMobileAlreadyRegistered
	}
	container, ok := cli.Store.Container.(store.DeviceContainer)
	if !ok {
		return errors.New("device store does not support mobile registration persistence")
	}
	cc, national, err := SplitMobileNumber(phone)
	if err != nil {
		return err
	}
	if cli.mobileRegistration != nil &&
		cli.mobileRegistration.State.CountryCode+cli.mobileRegistration.State.NationalNumber == cc+national {
		cli.mobileRegistration = nil
		cli.mobileP256PrivateKey = nil
	}
	return container.DeletePendingMobileRegistration(ctx, cc+national)
}

// SubmitMobileCode verifies an OTP the user typed, against the identity that a
// previous RequestMobileCode or ResumeMobileRegistration established.
//
// It is one step of a longer exchange, not the whole of it. The server may accept
// the code and still answer security_code, or hold the account for consent; each of
// those is a separate call (RegisterMobileTwoFactor, RegisterMobileWithConsent) and
// each is recorded in the saved status. That split is what lets a worker drive the
// flow from a queue, one user action per message, instead of holding a goroutine
// open waiting for a frontend.
//
// A wrong OTP comes back as a *MobileRegistrationError and leaves the attempt
// resumable: the saved status stays on waiting_code.
func (cli *Client) SubmitMobileCode(ctx context.Context, code string) (*MobileRegistrationResponse, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return nil, errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()
	if cli.mobileRegistration == nil {
		return nil, errors.New("no mobile registration in progress; call RequestMobileCode or ResumeMobileRegistration first")
	}
	if progress := cli.mobileRegistration.State.Progress; progress != nil {
		if err := checkMobileStage(progress, MobileRegistrationWaitingCode); err != nil {
			return nil, err
		}
	}
	return cli.mobileOperation(ctx, "/register", "", func() (*MobileRegistrationResponse, error) {
		return cli.registerMobileLocked(ctx, code, false, nil)
	})
}

// RegisterMobile completes registration by verifying the OTP code via /register.
// If the server responds with reason=security_code, call RegisterMobileTwoFactor
// with the PIN. On success, the device is persisted and the client is ready for
// Connect().
//
// reason=consent is returned as an error and the saved attempt is left intact, so
// nothing is spent on a number the caller has no age signal for. The answer to
// that gate is a separate request — POST /consent, carrying the account holder's
// date of birth — and it is not the Android profile that clears it: the consent
// fields the Android request adds (tos_version, education_screen_displayed,
// clicked_education_link) belong to /code and do nothing here.
//
// Use RegisterMobileWithConsent when the caller has the date of birth.
func (cli *Client) RegisterMobile(ctx context.Context, code string) (*MobileRegistrationResponse, error) {
	return cli.registerMobile(ctx, code, false, nil)
}

// SubmitMobileAgeConsent answers the consent gate directly on /consent, without
// presenting the OTP again.
//
// The OTP was already accepted: the server answered the earlier /register by holding
// the account, which is what this gate means. Presenting it a second time would spend
// another attempt for nothing, and attempts are what earn a too_recent. It also makes
// this usable after a restart, where the caller holds no code and the pending row is
// all that survived.
//
// The reply is the registration: it carries the account, and this promotes the device
// from it. Returns ErrMobileRegistrationState if no attempt is waiting on consent.
func (cli *Client) SubmitMobileAgeConsent(ctx context.Context, consent MobileAgeConsent) (*MobileRegistrationResponse, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return nil, errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()
	if cli.mobileRegistration == nil {
		return nil, errors.New("no mobile registration in progress; call RequestMobileCode or ResumeMobileRegistration first")
	}
	if progress := cli.mobileRegistration.State.Progress; progress != nil {
		if err := checkMobileStage(progress, MobileRegistrationWaitingConsent); err != nil {
			return nil, err
		}
	}
	return cli.mobileOperation(ctx, "/consent", "", func() (*MobileRegistrationResponse, error) {
		resp, err := cli.mobileRegistration.ConfirmConsent(ctx, consent)
		if err == nil {
			return cli.promoteMobileDevice(ctx, resp)
		}
		return resp, err
	})
}

// promoteMobileDevice turns a completed registration reply into a saved device.
// Split out of registerMobile so a reply that completes the registration on another
// endpoint — /consent — promotes the device the same way a /register success does.
func (cli *Client) promoteMobileDevice(ctx context.Context, resp *MobileRegistrationResponse) (*MobileRegistrationResponse, error) {
	phone := resp.Login
	if phone == "" {
		phone = cli.mobileRegistration.State.CountryCode + cli.mobileRegistration.State.NationalNumber
	}
	if !digits(phone) {
		return resp, errors.New("invalid login from server")
	}

	jid := types.NewJID(phone, types.DefaultUserServer)
	jidPtr := &jid

	state := cli.mobileRegistration.State
	device := &store.Device{
		Log:                cli.Store.Log,
		Container:          cli.Store.Container,
		NoiseKey:           keys.NewKeyPairFromPrivateKey(state.NoisePrivate),
		IdentityKey:        keys.NewKeyPairFromPrivateKey(state.IdentityPrivate),
		SignedPreKey:       &keys.PreKey{KeyPair: *keys.NewKeyPairFromPrivateKey(state.SignedPreKeyPrivate), KeyID: state.SignedPreKeyID, Signature: &state.SignedPreKeySignature},
		RegistrationID:     state.RegistrationID,
		AdvSecretKey:       cli.Store.AdvSecretKey,
		ID:                 jidPtr,
		Mobile:             true,
		MobileVersion:      state.Version,
		MobilePhoneID:      state.PhoneID,
		MobileOSVersion:    state.OSVersion,
		MobileModel:        state.Model,
		MobileManufacturer: state.Manufacturer,
		Platform:           "android",
		PushName:           "~",
		// Account is required by PutDevice; the web flow receives it from the
		// server during pairing, but /register doesn't send it, so build it here
		// with the same primitives pair.go verifies.
		Account: buildMobileADVIdentity(keys.NewKeyPairFromPrivateKey(state.IdentityPrivate)),
	}
	if err := device.Save(ctx); err != nil {
		return resp, fmt.Errorf("registered phone but failed to persist mobile device: %w", err)
	}
	pendingStore := cli.Store.Container.(store.DeviceContainer)
	if err := pendingStore.DeletePendingMobileRegistration(ctx, state.CountryCode+state.NationalNumber); err != nil {
		return resp, fmt.Errorf("device registered but failed to remove pending registration: %w", err)
	}

	cli.Store = device
	cli.paired.Store(true)
	cli.dispatchEvent(&events.MobileRegistered{Phone: phone, LID: resp.LID})
	return resp, nil
}

// RegisterMobileWithConsent is RegisterMobile with an age signal to answer the
// consent gate with.
//
// On reason=consent it posts the signal to /consent and completes the registration
// from that reply. There is deliberately no second /register: on a successful
// /consent the official client files the reply's jid and lid as the registration
// identity and *cancels* the registration-retry alarm (WaConsentRepository.A00,
// whose C14Y.A0I call is logged as "reg_retry_verification_timer_canceled").
// Repeating /register would spend a second attempt on the number for nothing, and
// attempts are what earn a too_recent.
func (cli *Client) RegisterMobileWithConsent(ctx context.Context, code string, consent MobileAgeConsent) (*MobileRegistrationResponse, error) {
	return cli.registerMobile(ctx, code, false, &consent)
}

// RegisterMobileTwoFactor completes the security_code (2FA PIN) step.
func (cli *Client) RegisterMobileTwoFactor(ctx context.Context, pin string) (*MobileRegistrationResponse, error) {
	return cli.registerMobile(ctx, pin, true, nil)
}

// MobileRegistrationCallbacks supplies the values a registration attempt needs
// partway through, so a whole attempt can run without the caller reimplementing
// the server's sequencing.
//
// Every callback is optional except Code, and every one is asked at most once. A
// value that is never needed is never asked for, so an iOS-only attempt is not
// blocked on a PIN prompt.
type MobileRegistrationCallbacks struct {
	// Code supplies the code delivered out-of-band. It is asked once, with the
	// channel the server actually used, which is not necessarily the one
	// requested: the server may answer /code with a different method.
	Code func(ctx context.Context, method string) (string, error)

	// TwoFactorPIN supplies an existing PIN when the server answers
	// reason=security_code.
	TwoFactorPIN func(ctx context.Context) (string, error)

	// AgeConsent supplies the account holder's date of birth when the server holds
	// the account pending consent. The signal goes to /consent; the code is not
	// re-sent and no new attempt is made.
	AgeConsent func(ctx context.Context) (MobileAgeConsent, error)
}

// RegisterWithMethod runs a whole mobile registration over a delivery channel the
// caller chose, driving the server's continuations as they arrive: the code, an
// existing two-factor PIN, an age signal. It returns once the account is
// registered.
//
// Choose the channel with ProbeRegistration first, which costs no attempt:
// /exist cannot tell which channels work, so the choice belongs to the caller.
// Passing an empty method falls back to the server's preference.
//
// A continuation this build cannot answer stops the attempt rather than spinning:
// a captcha challenge returns ErrMobileCaptcha. A refusal from the server is
// returned as a *MobileRegistrationError with its reason intact, and the attempt
// stays resumable with ResumeMobileRegistration.
func (cli *Client) RegisterWithMethod(ctx context.Context, phone, method string, cb MobileRegistrationCallbacks) (*MobileRegistrationResponse, error) {
	if cb.Code == nil {
		return nil, errors.New("mobile registration needs a Code callback to supply the code")
	}

	// /exist and /code, so the server's own pick of channel is visible to Code.
	sent, err := cli.RequestMobileCode(ctx, phone, method)
	if err != nil {
		return nil, err
	}
	code, err := cb.Code(ctx, sent.Method)
	if err != nil {
		return nil, err
	}
	return cli.ContinueMobileRegistration(ctx, code, cb)
}

// ContinueMobileRegistration completes an attempt whose code has already been
// requested, driving the same continuations as RegisterWithMethod. Use it after
// ResumeMobileRegistration, when a code arrived for an attempt made earlier and
// asking for another would spend a second one.
//
// Code is not consulted: the code was requested by whoever made the attempt. The PIN
// and age-signal callbacks are asked only if the server turns out to need them.
func (cli *Client) ContinueMobileRegistration(ctx context.Context, code string, cb MobileRegistrationCallbacks) (*MobileRegistrationResponse, error) {
	resp, err := cli.RegisterMobile(ctx, code)

	// The server answers /register with continuations rather than a final verdict:
	// a code can be accepted and still need a PIN or an age signal. Each iteration
	// makes exactly one call and decides the next from that call's answer. Asking
	// each value once is what bounds the loop — a server that keeps asking for
	// something already supplied is reported, not retried.
	var askedPIN, askedConsent bool
	for err != nil {
		var regErr *MobileRegistrationError
		if !errors.As(err, &regErr) {
			return resp, err
		}
		switch {
		case regErr.Response.IsChallenge():
			// Both wrapped, so the caller can branch on ErrMobileCaptcha and still
			// reach the challenge image and the rest of the server's diagnostic on
			// the *MobileRegistrationError underneath.
			return resp, fmt.Errorf("%w: %w", ErrMobileCaptcha, err)

		case regErr.Response.Reason == "security_code" && !askedPIN:
			if cb.TwoFactorPIN == nil {
				return resp, fmt.Errorf("the server wants the existing two-factor PIN and no TwoFactorPIN callback was given: %w", err)
			}
			askedPIN = true
			pin, perr := cb.TwoFactorPIN(ctx)
			if perr != nil {
				return resp, perr
			}
			resp, err = cli.RegisterMobileTwoFactor(ctx, pin)

		case isMobileConsentGate(&regErr.Response) && !askedConsent:
			if cb.AgeConsent == nil {
				return resp, fmt.Errorf("the server is holding the account pending consent (pending=%s) and no AgeConsent callback was given: %w",
					regErr.Response.Pending, err)
			}
			askedConsent = true
			consent, cerr := cb.AgeConsent(ctx)
			if cerr != nil {
				return resp, cerr
			}
			// The code was accepted; the account is held for an age signal. Consent
			// is a separate endpoint and its reply is the registration — no new
			// attempt, no new code. It does go through registerMobile, so the
			// accepted code is presented to /register once more on the way, which
			// is the sequence the consent flow was verified against end to end.
			resp, err = cli.RegisterMobileWithConsent(ctx, code, consent)

		default:
			// Either a refusal with no continuation left to give, or the server
			// asking again for a value already supplied.
			return resp, err
		}
	}
	return resp, nil
}

func (cli *Client) registerMobile(ctx context.Context, code string, twoFactor bool, consent *MobileAgeConsent) (*MobileRegistrationResponse, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	if !cli.mobileRegistrationLock.TryLock() {
		return nil, errors.New("mobile registration already in progress")
	}
	defer cli.mobileRegistrationLock.Unlock()
	// Interactive PIN commands must persist their continuation just like OTP commands.
	if twoFactor && cli.mobileRegistration != nil {
		progress := cli.mobileRegistration.State.Progress
		if progress != nil && progress.Stage == MobileRegistrationWaitingPIN {
			if err := checkMobileStage(progress, MobileRegistrationWaitingPIN); err != nil {
				return nil, err
			}
			return cli.mobileOperation(ctx, "/register", "", func() (*MobileRegistrationResponse, error) {
				return cli.registerMobileLocked(ctx, code, true, consent)
			})
		}
	}
	return cli.registerMobileLocked(ctx, code, twoFactor, consent)
}

// registerMobileLocked is registerMobile without the lock, for callers that already
// hold it in order to journal the request and its outcome together.
func (cli *Client) registerMobileLocked(ctx context.Context, code string, twoFactor bool, consent *MobileAgeConsent) (*MobileRegistrationResponse, error) {
	if cli.mobileRegistration == nil {
		return nil, errors.New("no mobile registration in progress; call RequestMobileCode or ResumeMobileRegistration first")
	}

	client := cli.mobileRegistration
	var resp *MobileRegistrationResponse
	var err error

	if twoFactor {
		resp, err = client.ConfirmTwoFactorPIN(ctx, code)
	} else {
		resp, err = client.VerifyCode(ctx, code)
	}
	if err != nil && consent != nil && isMobileConsentGate(resp) {
		// The code was accepted; the server is holding the account for an age
		// signal. Answer it on /consent, and take that reply as the result.
		gatedErr := err
		resp, err = client.ConfirmConsent(ctx, *consent)
		if err == nil {
			// The consent reply carries the account, but not always its number;
			// the client falls back to the one it filed before the gate.
			var regErr *MobileRegistrationError
			hasGate := errors.As(gatedErr, &regErr)
			if resp.Login == "" && hasGate {
				resp.Login = regErr.Response.Login
			}
			if resp.LID == "" && hasGate {
				resp.LID = regErr.Response.LID
			}
		}
	}
	if err != nil {
		return resp, err
	}

	// The reply completed the registration: persist the device and drop the attempt.
	// A reply that arrived on /consent takes this same path, via SubmitMobileAgeConsent.
	return cli.promoteMobileDevice(ctx, resp)
}

// MobileRegistrationStatus is the saved state of a mobile registration attempt: the
// last answer from WhatsApp plus where the attempt stands. It is persisted in the
// same snapshot as the identity, so it survives a pod restart, and it deliberately
// holds no OTP or PIN — those are supplied per command and never stored.
//
// Every field is a fact about the last completed exchange, so a caller can rebuild
// a panel from it without contacting WhatsApp.
type MobileRegistrationStatus struct {
	Phone string

	// Stage is what the attempt is waiting on: one of the MobileRegistration*
	// constants. outcome_unknown means a request was sent and no reply was recorded,
	// and it must be confirmed by the user before anything is sent again.
	Stage string
	// Operation is the endpoint of the in-flight or last request: /exist, /code,
	// /register or /consent. Empty before the first request.
	Operation string
	// Method is the channel the last /code used.
	Method string

	CodeAttempted bool
	CodeRespAt    int64
	CodeResponse  *MobileRegistrationResponse
	ExistResponse *MobileRegistrationResponse
	// LastResponse is the most recent parsed answer from any stage.
	LastResponse *MobileRegistrationResponse
	// HTTPStatus is that answer's status code, or 0 when no answer was recorded.
	HTTPStatus int

	// RetryAt is the earliest time the server said to retry, in Unix seconds.
	RetryAt int64
	// RetryAtByMethod is a per-channel cooldown, because the server sets *_wait per
	// channel and they do not move together.
	RetryAtByMethod map[string]int64

	Registered bool
	LID        string
	// UpdatedAt is a Unix timestamp of the last recorded exchange.
	UpdatedAt int64
}

// Blocked reports whether WhatsApp refused this attempt outright.
func (s *MobileRegistrationStatus) Blocked() bool {
	return s != nil && s.Stage == MobileRegistrationBlocked
}

// Awaiting reports whether the attempt is waiting on a value the user must supply.
func (s *MobileRegistrationStatus) Awaiting(stage string) bool {
	return s != nil && s.Stage == stage
}

// GetMobileRegistrationStatus returns the saved state of a pending registration without making network requests.
func (cli *Client) GetMobileRegistrationStatus(ctx context.Context, phone string) (*MobileRegistrationStatus, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	cc, national, err := SplitMobileNumber(phone)
	if err != nil {
		return nil, err
	}
	phoneNorm := cc + national

	pendingStore, ok := cli.Store.Container.(store.DeviceContainer)
	if !ok {
		return nil, errors.New("device store does not support mobile registration persistence")
	}
	snapshot, err := pendingStore.GetPendingMobileRegistration(ctx, phoneNorm)
	if err != nil {
		return nil, err
	}
	if snapshot == nil {
		return nil, nil
	}

	state, err := RestoreMobileRegistrationState(snapshot)
	if err != nil {
		return nil, err
	}
	if state.Progress != nil {
		// A snapshot written before Progress existed has a real identity and an
		// unknown position in the flow. Reporting unknown is the safe reading: the
		// caller asks the user rather than resending.
		state.Progress.Phone = phoneNorm
		if state.Progress.Stage == "" {
			state.Progress.Stage = MobileRegistrationUnknown
		}
		return state.Progress, nil
	}
	return &MobileRegistrationStatus{
		Phone:         phoneNorm,
		Stage:         MobileRegistrationUnknown,
		CodeAttempted: state.P256PrivateKey != nil,
	}, nil
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
