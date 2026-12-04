// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.codec.report.ReportSummary
import dev.vulnlog.lib.codec.report.labelImpact
import dev.vulnlog.lib.codec.report.labelJustification
import dev.vulnlog.lib.codec.report.labelPackageName
import dev.vulnlog.lib.codec.report.sortPackages
import dev.vulnlog.lib.codec.report.sortResolutions
import dev.vulnlog.lib.codec.report.sortTagValues
import dev.vulnlog.lib.codec.report.summarizeReports
import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.model.Purl
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState

/**
 * The texts the table shows for one entry, made safe for a terminal and named as the other reports name them.
 * They are not yet wrapped or styled, so the table can measure its columns from them.
 */
internal data class EntryText(
    val state: WorkState,
    /** The primary ID first, then the aliases. */
    val ids: List<String>,
    val name: String?,
    val impact: String,
    /** Only an entry that is affected has a severity. */
    val severity: Severity?,
    /** Only an entry that is not affected has a justification. */
    val justification: String?,
    val disposition: String,
    val releases: String,
    val fixedIn: String,
    val description: String?,
    /** Each package with its version and ecosystem, null when the entry names none. */
    val packages: String?,
    /** The tags, null when the entry has none. */
    val tags: String?,
    /** Who reported the vulnerability and when, null without reports. */
    val reports: String?,
    val analysis: String?,
    val analyzedAt: String?,
    /** One line per resolution, each with its release, date and note, never its internal reference. */
    val resolutions: List<String>,
)

internal fun describeEntry(entry: ImpactEntry): EntryText =
    EntryText(
        state = entry.state,
        ids = (listOf(entry.primaryId) + entry.aliases).map { sanitize(it.id) },
        name = cleanText(entry.name),
        impact = labelImpact(entry.impact),
        severity = (entry.impact as? Impact.Affected)?.severity,
        justification = labelJustification(entry.impact),
        disposition = entry.disposition?.let(::canonical).orEmpty(),
        releases = listReleases(entry.reportFor),
        fixedIn = listReleases(entry.fixedIn),
        description = cleanText(entry.shortDescription),
        packages = listPackages(entry.packages),
        tags = sortTagValues(entry.tags).takeIf { it.isNotEmpty() }?.joinToString(", ")?.let(::sanitize),
        reports = listReports(entry.reports),
        analysis = cleanText(entry.analysis),
        analyzedAt = entry.analyzedAt?.toString(),
        resolutions = sortResolutions(entry.resolutions).map(::describeResolution),
    )

private fun listPackages(packages: Set<Purl>): String? =
    sortPackages(packages).takeIf { it.isNotEmpty() }?.joinToString(", ") { sanitize(describePackage(it)) }

private fun describePackage(purl: Purl): String =
    listOfNotNull(labelPackageName(purl), purl.version, "(${purl.ecosystem.value})").joinToString(" ")

private fun listReports(reports: Set<ReportEntry>): String? =
    summarizeReports(reports).takeIf { it.isNotEmpty() }?.joinToString(", ", transform = ::describeReport)

/** For example `trivy on 2026-11-14` or `other (Customer pentest) on 2026-11-20`. */
private fun describeReport(report: ReportSummary): String {
    val source = cleanText(report.source)?.let { "(${it.replace('\n', ' ')})" }
    val at = report.at?.let { "on $it" }
    return sanitize(listOfNotNull(report.reporter.canonical(), source, at).joinToString(" "))
}

/** For example `in 1.2.0 on 2026-11-14. Updated lib to 2.0.` */
private fun describeResolution(resolution: Resolution): String {
    val shipped = listOfNotNull("in ${resolution.release.value}", resolution.at?.let { "on $it" }).joinToString(" ")
    return sanitize(listOfNotNull("$shipped.", cleanText(resolution.note)).joinToString(" "))
}

private fun listReleases(releases: Set<Release>): String = sanitize(releases.joinToString(", ") { it.value })
