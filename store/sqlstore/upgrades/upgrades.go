// Copyright (c) 2025 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package upgrades

import (
	"embed"

	"go.mau.fi/util/dbutil"
)

//go:embed *.sql
var upgrades embed.FS

// Schema v18 is already deployed; keep its migration history even though the
// current client code no longer uses the mobile metadata.
var Table = dbutil.BuildUpgradeTable().WithFS(upgrades).
	WithRaw(17, 18, 18, "Reconcile mobile device metadata", dbutil.TxnModeOn, upgradeMobileDevice).
	Finish()
