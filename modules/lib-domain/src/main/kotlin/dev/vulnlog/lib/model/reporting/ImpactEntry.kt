// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.model.reporting

import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Purl
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.VulnId

data class ImpactEntry(
    val state: WorkState,
    val primaryId: VulnId,
    /** The other IDs the vulnerability is known by, never [primaryId]. */
    val aliases: Set<VulnId>,
    val shortDescription: String?,
    val packages: Set<Purl>,
    val impact: Impact,
    val disposition: Disposition?,
    val analysis: String?,
    val reportFor: Set<Release>,
    val fixedIn: Set<Release>,
)
