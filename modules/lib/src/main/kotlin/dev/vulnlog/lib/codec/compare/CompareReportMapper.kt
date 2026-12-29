// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare

import dev.vulnlog.lib.codec.compare.dto.CompareReportDto
import dev.vulnlog.lib.codec.compare.dto.CompareSummaryDto
import dev.vulnlog.lib.codec.compare.dto.ComparedEntryDto
import dev.vulnlog.lib.codec.compare.dto.ComparedVulnerabilityDto
import dev.vulnlog.lib.codec.compare.dto.FileEntriesDto
import dev.vulnlog.lib.codec.compare.dto.FilterDto
import dev.vulnlog.lib.codec.report.formatGeneratedAt
import dev.vulnlog.lib.codec.report.labelJustification
import dev.vulnlog.lib.codec.report.labelSeverity
import dev.vulnlog.lib.codec.report.labelVerdict
import dev.vulnlog.lib.codec.report.sortInDeclaredOrder
import dev.vulnlog.lib.codec.report.sortTagValues
import dev.vulnlog.lib.codec.report.sortVulnIdValues
import dev.vulnlog.lib.codec.report.toProjectDto
import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.reporting.CompareReport
import dev.vulnlog.lib.model.reporting.ComparedEntry
import dev.vulnlog.lib.model.reporting.ComparedVulnerability
import dev.vulnlog.lib.model.reporting.FileEntries

private const val FORMAT_VERSION = 1

internal object CompareReportMapper {
    fun toDto(report: CompareReport): CompareReportDto =
        CompareReportDto(
            formatVersion = FORMAT_VERSION,
            project = toProjectDto(report.project),
            generatedAt = formatGeneratedAt(report.generatedAt),
            vulnlogVersion = report.vulnlogVersion,
            inputs = report.inputs,
            filter =
                FilterDto(
                    all = report.listAll,
                    tags = sortTagValues(report.filter),
                    vulnIds = sortVulnIdValues(report.filter),
                ),
            summary = CompareSummaryDto(report.summary.compared, report.summary.differing),
            vulnerabilities = report.vulnerabilities.map(::toVulnerabilityDto),
        )

    private fun toVulnerabilityDto(vulnerability: ComparedVulnerability): ComparedVulnerabilityDto =
        ComparedVulnerabilityDto(
            primaryId = vulnerability.primaryId.id,
            aliases = vulnerability.aliases.map { it.id },
            differences = sortInDeclaredOrder(vulnerability.differences).map { it.canonical() },
            files = vulnerability.entriesByFile.map(::toFileEntriesDto),
        )

    private fun toFileEntriesDto(fileEntries: FileEntries): FileEntriesDto =
        FileEntriesDto(file = fileEntries.file, entries = fileEntries.entries.map(::toEntryDto))

    private fun toEntryDto(entry: ComparedEntry): ComparedEntryDto =
        ComparedEntryDto(
            primaryId = entry.primaryId.id,
            state = entry.state.canonical(),
            verdict = labelVerdict(entry.impact),
            severity = labelSeverity(entry.impact),
            justification = labelJustification(entry.impact),
            disposition = entry.disposition?.let { canonical(it) },
            fixedIn = entry.fixedIn?.value,
            analysis = entry.analysis,
        )
}
