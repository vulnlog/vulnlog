// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.model.reporting

import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Purl
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VulnId
import java.time.LocalDate

data class ImpactEntry(
    val state: WorkState,
    val primaryId: VulnId,
    /** The other IDs the vulnerability is known by, never [primaryId]. */
    val aliases: Set<VulnId>,
    /** The common name, such as Log4Shell. */
    val name: String?,
    val shortDescription: String?,
    val packages: Set<Purl>,
    val tags: Set<Tag>,
    /** The scanner reports that found the vulnerability. */
    val reports: Set<ReportEntry>,
    val impact: Impact,
    val disposition: Disposition?,
    val analysis: String?,
    val analyzedAt: LocalDate?,
    val reportFor: Set<Release>,
    val fixedIn: Set<Release>,
    /** How the vulnerability was addressed. Merged files can each bring their own. */
    val resolutions: Set<Resolution>,
)
