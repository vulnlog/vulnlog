// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import dev.vulnlog.lib.codec.compare.CompareReportEncoder
import dev.vulnlog.lib.core.filter.FilterOutcome
import dev.vulnlog.lib.core.filter.FilterRequest
import dev.vulnlog.lib.core.filter.resolveFilter
import dev.vulnlog.lib.core.reporting.CompareReport
import dev.vulnlog.lib.core.reporting.NamedVulnlogFile
import dev.vulnlog.lib.core.reporting.compareVulnerabilities
import dev.vulnlog.lib.core.reporting.sharedProject
import dev.vulnlog.lib.core.reporting.summarizeComparison
import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.document.validation.ValidVulnlogProject

fun generateCompareReport(
    projects: List<ValidVulnlogProject>,
    request: CompareReportRequest,
): CompareReportOutcome {
    val files = projects.map { it.vulnlogProjectFile }
    val project = sharedProject(files) ?: return CompareReportProjectsDiffer(files.map { it.project }.distinct())
    val filter =
        when (val outcome = resolveFilter(FilterRequest(tags = request.tags, vulnIds = request.vulnIds), files)) {
            is FilterOutcome.Resolved -> outcome.filter
            is FilterOutcome.Rejected -> return CompareReportFilterRejected(outcome.problems)
        }
    val displayNames = chooseDisplayNames(projects.map { it.inputDocument })
    val namedFiles = displayNames.zip(files, ::NamedVulnlogFile)
    val compared = compareVulnerabilities(namedFiles, filter.tags, filter.vulnIds)
    val differing = compared.filter { it.differences.isNotEmpty() }
    val report =
        CompareReport(
            project = project,
            inputs = displayNames,
            vulnerabilities = if (request.listAll) compared else differing,
            summary = summarizeComparison(compared),
            listAll = request.listAll,
            filter = filter,
            generatedAt = request.generatedAt,
            vulnlogVersion = request.vulnlogVersion,
        )

    val content =
        when (request.format) {
            CompareReportFormat.TABLE -> CompareReportEncoder.encodeToTable(report)
            CompareReportFormat.JSON -> CompareReportEncoder.encodeToJson(report)
        }
    return CompareReportOutcome.Generated(report, content)
}

/** Release branches often all call their file `vulnlog.yaml`. Only the path tells these files apart. */
private fun chooseDisplayNames(documents: List<InputDocument>): List<String> {
    val filenameCounts = documents.groupingBy { it.filename }.eachCount()
    return documents.map { if (filenameCounts.getValue(it.filename) > 1) it.source else it.filename }
}
