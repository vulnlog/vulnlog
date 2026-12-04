// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.core.findDisposition
import dev.vulnlog.lib.core.findWorkState
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VulnerabilityEntry
import dev.vulnlog.lib.model.VulnlogFile
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState

/** The project every file declares, or null when they differ: a report merges files of one project only. */
fun sharedProject(files: Collection<VulnlogFile>): Project? = files.map { it.project }.distinct().singleOrNull()

fun collectImpactEntries(vulnlogFile: VulnlogFile): Set<ImpactEntry> =
    vulnlogFile.vulnerabilities
        .asSequence()
        .map { vuln ->
            ImpactEntry(
                state = findWorkState(vuln),
                primaryId = vuln.id,
                aliases = vuln.aliases.toSet(),
                name = vuln.name,
                shortDescription = vuln.description,
                packages = vuln.packages.toSet(),
                tags = vuln.tags.toSet(),
                reports = vuln.reports.toSet(),
                impact = defineImpact(vuln),
                disposition = findDisposition(vuln.verdict),
                analysis = vuln.analysis,
                analyzedAt = vuln.analyzedAt,
                reportFor = vuln.releases.toSet(),
                fixedIn = setOfNotNull(vuln.resolution?.release),
                resolutions = setOfNotNull(vuln.resolution),
            )
        }.toSet()

/**
 * The same vulnerability from several files becomes one row. Entries that disagree on state, impact, disposition or
 * analysis stay separate rows, so the report does not hide the disagreement.
 */
fun mergeImpactEntries(entries: List<ImpactEntry>): List<ImpactEntry> =
    entries
        .groupBy { it.primaryId }
        .flatMap { (_, group) ->
            group
                .groupBy { MergeKey(it.state, it.impact, it.disposition, it.analysis) }
                .map { (_, mergeable) -> mergeable.reduce(::mergeTwo) }
        }

private data class MergeKey(
    val state: WorkState,
    val impact: Impact,
    val disposition: Disposition?,
    val analysis: String?,
)

private fun mergeTwo(
    a: ImpactEntry,
    b: ImpactEntry,
): ImpactEntry =
    a.copy(
        aliases = a.aliases + b.aliases,
        name = a.name ?: b.name,
        shortDescription = a.shortDescription ?: b.shortDescription,
        packages = a.packages + b.packages,
        tags = a.tags + b.tags,
        reports = a.reports + b.reports,
        // The same analysis, confirmed again later, is as current as its latest date.
        analyzedAt = listOfNotNull(a.analyzedAt, b.analyzedAt).maxOrNull(),
        reportFor = a.reportFor + b.reportFor,
        fixedIn = a.fixedIn + b.fixedIn,
        resolutions = a.resolutions + b.resolutions,
    )

fun severityOf(impact: Impact): Severity? =
    when (impact) {
        is Impact.Affected -> impact.severity
        is Impact.NotAffected, Impact.Unknown -> null
    }

internal fun defineImpact(vulnEntry: VulnerabilityEntry): Impact =
    when (val verdict = vulnEntry.verdict) {
        is Verdict.Affected -> Impact.Affected(verdict.severity)
        is Verdict.NotAffected -> Impact.NotAffected(verdict.justification)
        Verdict.UnderInvestigation -> Impact.Unknown
    }
