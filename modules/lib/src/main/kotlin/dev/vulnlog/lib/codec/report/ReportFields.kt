// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.report

import dev.vulnlog.lib.codec.report.dto.ProjectDto
import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.reporting.severityOf
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Purl
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.reporting.Impact
import java.time.Instant
import java.time.LocalDate
import java.time.temporal.ChronoUnit

// Their namespace names the distribution, not the package, so people know these packages by name alone.
private val DISTRIBUTION_ECOSYSTEMS = listOf("alpm", "apk", "deb", "rpm").map(::Ecosystem).toSet()

/*
 * The fields every report writes the same way, so a tool that reads one report also reads the other.
 */

internal fun toProjectDto(project: Project): ProjectDto =
    ProjectDto(organization = project.organization, name = project.name, author = project.author)

/** Seconds are precise enough to tell runs apart, and the table report shows no more either. */
internal fun formatGeneratedAt(generatedAt: Instant): String = generatedAt.truncatedTo(ChronoUnit.SECONDS).toString()

/**
 * The impact in one word or two, as the readable reports name it: the severity of an entry that is affected, or
 * `not affected`, or `not triaged`.
 */
internal fun labelImpact(impact: Impact): String =
    when (impact) {
        is Impact.Affected -> canonical(impact.severity)
        is Impact.NotAffected -> "not affected"
        Impact.Unknown -> "not triaged"
    }

/** `affected` or `not affected`, and null while untriaged, because the state already says so. */
internal fun labelVerdict(impact: Impact): String? =
    when (impact) {
        is Impact.Affected -> "affected"
        is Impact.NotAffected -> "not affected"
        Impact.Unknown -> null
    }

/** The severity of an entry that is affected. */
internal fun labelSeverity(impact: Impact): String? = severityOf(impact)?.let(::canonical)

/** The justification of an entry that is not affected, as the Vulnlog file writes it. */
internal fun labelJustification(impact: Impact): String? =
    when (impact) {
        is Impact.NotAffected -> canonical(impact.justification)
        is Impact.Affected, Impact.Unknown -> null
    }

/** The package name as its ecosystem writes it, such as `org.example:lib` for Maven or `@scope/lib` for npm. */
internal fun labelPackageName(purl: Purl): String =
    when {
        purl.namespace == null || purl.ecosystem in DISTRIBUTION_ECOSYSTEMS -> purl.name
        purl.ecosystem == Ecosystem("maven") -> "${purl.namespace}:${purl.name}"
        else -> "${purl.namespace}/${purl.name}"
    }

/**
 * Packages in a stable order, so the same input always gives the same report. By ecosystem, then by the name a reader
 * sees, not by the PURL, where `musl-utils@` sorts before `musl@` because `-` comes before `@`.
 */
internal fun sortPackages(packages: Set<Purl>): List<Purl> =
    packages.sortedWith(
        compareBy<Purl> { it.ecosystem.value }
            .thenBy { labelPackageName(it) }
            .thenBy(nullsFirst()) { it.version }
            .thenBy { it.value },
    )

/** The oldest first, so merged files read as a history. A resolution without a date comes last. */
internal fun sortResolutions(resolutions: Set<Resolution>): List<Resolution> =
    resolutions.sortedWith(compareBy<Resolution, LocalDate?>(nullsLast()) { it.at }.thenBy { it.release.value })

/** What a reader needs of a scanner report. The scanner IDs and the suppression only matter to the scanners. */
internal data class ReportSummary(
    val reporter: ReporterType,
    val at: LocalDate?,
    val source: String?,
)

/** The first report first, an undated one last. Merged files repeat reports, and each one shows once. */
internal fun summarizeReports(reports: Set<ReportEntry>): List<ReportSummary> =
    reports
        .map { ReportSummary(it.reporter, it.at, it.source) }
        .distinct()
        .sortedWith(compareBy<ReportSummary, LocalDate?>(nullsLast()) { it.at }.thenBy { it.reporter.canonical() })
