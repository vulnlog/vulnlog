// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.verdict

import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.VerdictKind
import dev.vulnlog.lib.model.VexJustification

/** What the caller asked to set on an entry, before any check against the verdict the entry has. */
data class VerdictRequest(
    val verdict: VerdictKind? = null,
    val severity: Severity? = null,
    val disposition: Disposition? = null,
    val justification: VexJustification? = null,
)
