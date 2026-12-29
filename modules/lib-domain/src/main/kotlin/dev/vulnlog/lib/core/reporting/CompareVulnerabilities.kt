// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.findDisposition
import dev.vulnlog.lib.core.findWorkState
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.VulnerabilityEntry
import dev.vulnlog.lib.model.VulnlogFile
import dev.vulnlog.lib.model.reporting.ComparedEntry
import dev.vulnlog.lib.model.reporting.ComparedVulnerability
import dev.vulnlog.lib.model.reporting.Difference
import dev.vulnlog.lib.model.reporting.FileEntries
import dev.vulnlog.lib.model.reporting.Impact

data class NamedVulnlogFile(
    val displayName: String,
    val file: VulnlogFile,
)

/**
 * Entries with a common ID or alias are the same vulnerability, even if only a third file connects them.
 *
 * [tags] and [vulnIds] select a vulnerability in all files. Otherwise, an entry without the tag would count as missing.
 */
fun compareVulnerabilities(
    files: List<NamedVulnlogFile>,
    tags: Set<Tag> = emptySet(),
    vulnIds: Set<VulnId> = emptySet(),
): List<ComparedVulnerability> =
    groupByVulnerability(files)
        .filter { entries -> matchesTags(entries, tags) && matchesVulnIds(entries, vulnIds) }
        .map { entries -> compareEntries(entries, files.map { it.displayName }) }

fun summarizeComparison(vulnerabilities: List<ComparedVulnerability>): CompareSummary =
    CompareSummary(
        compared = vulnerabilities.size,
        differing = vulnerabilities.count { it.differences.isNotEmpty() },
    )

/** The index identifies the file, because the same file can be passed twice. */
private data class LocatedEntry(
    val fileIndex: Int,
    val entry: VulnerabilityEntry,
)

private fun groupByVulnerability(files: List<NamedVulnlogFile>): List<List<LocatedEntry>> {
    val locatedEntries =
        files.flatMapIndexed { index, named -> named.file.vulnerabilities.map { LocatedEntry(index, it) } }
    val links = linkIds(locatedEntries.map { it.entry })
    return locatedEntries.groupBy { findRootId(it.entry.id.canonical(), links) }.values.toList()
}

/** All IDs of a vulnerability lead to the same root ID, which stands for the vulnerability. */
private fun linkIds(entries: List<VulnerabilityEntry>): Map<String, String> {
    val links = mutableMapOf<String, String>()
    entries.forEach { entry ->
        val rootId = findRootId(entry.id.canonical(), links)
        entry.aliases
            .map { alias -> findRootId(alias.canonical(), links) }
            .filter { it != rootId }
            .forEach { links[it] = rootId }
    }
    return links
}

private tailrec fun findRootId(
    id: String,
    links: Map<String, String>,
): String {
    val next = links[id] ?: return id
    return findRootId(next, links)
}

private fun matchesTags(
    entries: List<LocatedEntry>,
    tags: Set<Tag>,
): Boolean = tags.isEmpty() || entries.any { located -> located.entry.tags.any { it in tags } }

private fun matchesVulnIds(
    entries: List<LocatedEntry>,
    vulnIds: Set<VulnId>,
): Boolean {
    val requested = vulnIds.map { it.canonical() }
    return requested.isEmpty() || collectIds(entries).any { it.canonical() in requested }
}

/** Files can write the same ID in upper or lower case. */
private fun collectIds(entries: List<LocatedEntry>): List<VulnId> =
    entries.flatMap { listOf(it.entry.id) + it.entry.aliases }.distinctBy { it.canonical() }

private fun compareEntries(
    entries: List<LocatedEntry>,
    fileNames: List<String>,
): ComparedVulnerability {
    val ids = collectIds(entries)
    val entriesByFile =
        fileNames.mapIndexed { index, name ->
            FileEntries(name, entries.filter { it.fileIndex == index }.map { toComparedEntry(it.entry) })
        }
    return ComparedVulnerability(
        primaryId = ids.first(),
        aliases = ids.drop(1).toSet(),
        entriesByFile = entriesByFile,
        differences = findDifferences(entriesByFile),
    )
}

private fun toComparedEntry(entry: VulnerabilityEntry): ComparedEntry =
    ComparedEntry(
        primaryId = entry.id,
        state = findWorkState(entry),
        impact = defineImpact(entry),
        disposition = findDisposition(entry.verdict),
        fixedIn = entry.resolution?.release,
        analysis = entry.analysis,
    )

private fun findDifferences(entriesByFile: List<FileEntries>): Set<Difference> {
    val presentEntries = entriesByFile.map { it.entries }.filter { it.isNotEmpty() }
    // Only affected entries have a disposition, so a different verdict isn't a different disposition too.
    val affectedEntries =
        presentEntries
            .map { entries -> entries.filter { it.impact is Impact.Affected } }
            .filter { it.isNotEmpty() }
    return buildSet {
        if (presentEntries.size < entriesByFile.size) add(Difference.MISSING)
        if (differs(presentEntries) { it.impact }) add(Difference.VERDICT)
        if (differs(affectedEntries) { it.disposition }) add(Difference.DISPOSITION)
        if (differs(presentEntries) { it.fixedIn != null }) add(Difference.FIX)
        if (differs(presentEntries) { ignoreLineWrapping(it.analysis) }) add(Difference.ANALYSIS)
    }
}

private fun <T> differs(
    files: List<List<ComparedEntry>>,
    value: (ComparedEntry) -> T,
): Boolean = files.map { entries -> entries.map(value).toSet() }.distinct().size > 1

private val whitespace = Regex("\\s+")

private fun ignoreLineWrapping(analysis: String?): String = analysis.orEmpty().replace(whitespace, " ").trim()
