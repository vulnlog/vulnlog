// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.codec.report.ReportSummary
import dev.vulnlog.lib.codec.report.labelImpact
import dev.vulnlog.lib.codec.report.labelJustification
import dev.vulnlog.lib.codec.report.labelPackageName
import dev.vulnlog.lib.codec.report.sanitize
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
    /** Each package with its version, null when the entry names none. Packages of several ecosystems name theirs. */
    val packages: String?,
    /** The ecosystems of the packages, null when the entry names none. */
    val ecosystems: String?,
    /** The tags, null when the entry has none. */
    val tags: String?,
    /** Who reported the vulnerability, each reporter once, null without reports. */
    val reports: String?,
    /** When the vulnerability was first reported, null when no report has a date. */
    val reportedAt: String?,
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
        ecosystems = listEcosystems(entry.packages),
        tags = sortTagValues(entry.tags).takeIf { it.isNotEmpty() }?.joinToString(", ")?.let(::sanitize),
        reports = listReports(entry.reports),
        reportedAt = summarizeReports(entry.reports).firstNotNullOfOrNull { it.at }?.toString(),
        analysis = cleanText(entry.analysis),
        analyzedAt = entry.analyzedAt?.toString(),
        resolutions = sortResolutions(entry.resolutions).map(::describeResolution),
    )

/** The ecosystem shows apart from the packages. Only beside several ecosystems does each package name its own. */
private fun listPackages(packages: Set<Purl>): String? {
    val ecosystemPerPackage = packages.map { it.ecosystem }.distinct().size > 1
    return sortPackages(packages)
        .takeIf { it.isNotEmpty() }
        ?.joinToString(", ") { sanitize(describePackage(it, ecosystemPerPackage)) }
}

private fun describePackage(
    purl: Purl,
    withEcosystem: Boolean,
): String =
    listOfNotNull(
        labelPackageName(purl),
        purl.version,
        "(${purl.ecosystem.value})".takeIf { withEcosystem },
    ).joinToString(" ")

private fun listEcosystems(packages: Set<Purl>): String? =
    packages
        .map { it.ecosystem.value }
        .distinct()
        .sorted()
        .takeIf { it.isNotEmpty() }
        ?.joinToString(", ")
        ?.let(::sanitize)

/** The first reporter first. The dates show apart, so a reporter that reported twice shows once. */
private fun listReports(reports: Set<ReportEntry>): String? =
    summarizeReports(reports)
        .map(::describeReport)
        .distinct()
        .takeIf { it.isNotEmpty() }
        ?.joinToString(", ")

/** For example `trivy` or `other (Customer pentest)`. */
private fun describeReport(report: ReportSummary): String {
    val source = cleanText(report.source)?.let { "(${it.replace('\n', ' ')})" }
    return sanitize(listOfNotNull(report.reporter.canonical(), source).joinToString(" "))
}

/** For example `in 1.2.0 on 2026-11-14. Updated lib to 2.0.` */
private fun describeResolution(resolution: Resolution): String {
    val shipped = listOfNotNull("in ${resolution.release.value}", resolution.at?.let { "on $it" }).joinToString(" ")
    return sanitize(listOfNotNull("$shipped.", cleanText(resolution.note)).joinToString(" "))
}

private fun listReleases(releases: Set<Release>): String = sanitize(releases.joinToString(", ") { it.value })
