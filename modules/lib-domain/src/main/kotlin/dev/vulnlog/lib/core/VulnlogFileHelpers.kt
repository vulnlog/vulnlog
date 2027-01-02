// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.VulnerabilityEntry
import dev.vulnlog.lib.model.VulnlogFile

/** The release identifiers defined in [vulnlog]. */
fun knownReleases(vulnlog: VulnlogFile): Set<Release> = vulnlog.releases.map { it.id }.toSet()

/** The tag identifiers defined in [vulnlog]. */
fun knownTags(vulnlog: VulnlogFile): Set<Tag> = vulnlog.tags.map { it.id }.toSet()

/** The entry that has [id] as its ID or as an alias. */
fun findEntryByIdOrAlias(
    entries: List<VulnerabilityEntry>,
    id: VulnId,
): VulnerabilityEntry? = entries.firstOrNull { entry -> entry.id == id || id in entry.aliases }
