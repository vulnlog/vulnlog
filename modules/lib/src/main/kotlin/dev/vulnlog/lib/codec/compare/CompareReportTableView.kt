// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare

import dev.vulnlog.lib.codec.report.sanitize
import dev.vulnlog.lib.codec.report.sortInDeclaredOrder
import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.reporting.CompareReport
import dev.vulnlog.lib.core.reporting.CompareSummary
import dev.vulnlog.lib.model.reporting.ComparedEntry
import dev.vulnlog.lib.model.reporting.ComparedVulnerability
import dev.vulnlog.lib.model.reporting.FileEntries

private const val COLUMN_GAP = "  "
private const val NO_ENTRY = "-"

private val whitespace = Regex("\\s+")

/** Doesn't wrap long lines, so that `grep` finds a whole row. */
internal fun renderCompareTable(report: CompareReport): String {
    val summary = describeSummary(report.summary)
    if (report.vulnerabilities.isEmpty()) return "$summary\n"

    val header = listOf("ID") + report.inputs + "Difference"
    val rows = report.vulnerabilities.map(::describeVulnerability)
    return "${alignColumns(listOf(header) + rows)}\n\n$summary\n"
}

private fun describeVulnerability(vulnerability: ComparedVulnerability): List<String> =
    listOf(vulnerability.primaryId.id) +
        vulnerability.entriesByFile.map(::describeStates) +
        sortInDeclaredOrder(vulnerability.differences).joinToString(", ") { it.canonical() }

private fun describeStates(fileEntries: FileEntries): String =
    fileEntries.entries
        .map(::describeState)
        .distinct()
        .joinToString(", ")
        .ifEmpty { NO_ENTRY }

private fun describeState(entry: ComparedEntry): String =
    listOfNotNull(entry.state.canonical(), entry.fixedIn?.let { "in ${it.value}" }).joinToString(" ")

private fun describeSummary(summary: CompareSummary): String {
    val vulnerabilities = if (summary.compared == 1) "vulnerability" else "vulnerabilities"
    val differ = if (summary.differing == 1) "differs" else "differ"
    return "${summary.compared} $vulnerabilities compared, ${summary.differing} $differ"
}

private fun putOnOneLine(cell: String): String = sanitize(cell).replace(whitespace, " ")

private fun alignColumns(rows: List<List<String>>): String {
    val cells = rows.map { row -> row.map(::putOnOneLine) }
    val widths = cells.first().indices.map { column -> cells.maxOf { row -> row[column].length } }
    return cells.joinToString("\n") { row ->
        row.zip(widths) { cell, width -> cell.padEnd(width) }.joinToString(COLUMN_GAP).trimEnd()
    }
}
