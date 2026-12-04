// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.codec.impact.FactColumn.DISPOSITION
import dev.vulnlog.lib.codec.impact.FactColumn.ECOSYSTEM
import dev.vulnlog.lib.codec.impact.FactColumn.FIXED_IN
import dev.vulnlog.lib.codec.impact.FactColumn.ID
import dev.vulnlog.lib.codec.impact.FactColumn.IMPACT
import dev.vulnlog.lib.codec.impact.FactColumn.RELEASES
import dev.vulnlog.lib.codec.impact.FactColumn.REPORTED

/** The columns of the table, in the order they appear. Each holds a short fact, so entries compare down a column. */
internal enum class FactColumn(
    val header: String,
) {
    ID("ID"),
    IMPACT("Impact"),
    DISPOSITION("Disposition"),
    RELEASES("Releases"),
    FIXED_IN("Fixed in"),
    ECOSYSTEM("Ecosystem"),
    REPORTED("Reported"),
}

// Shown only when they fit beside the others and an entry has a value. Otherwise they become labelled detail lines.
private val OPTIONAL_COLUMNS = listOf(ECOSYSTEM, REPORTED)

// One blank on either side of the text of a cell.
private const val CELL_PADDING = 2

// A GHSA ID fits on one line. A longer ID breaks, so the other columns keep their width.
private const val MAX_ID_WIDTH = 24

// A longer list of releases wraps, so it doesn't take the room the justifications need.
private const val MAX_RELEASES_WIDTH = 24

/** The columns a table shows, in order, each with the text width of its cells. With borders they fill the table. */
internal data class FactLayout(
    val widths: Map<FactColumn, Int>,
) {
    val columns: List<FactColumn> get() = widths.keys.toList()

    fun shows(column: FactColumn): Boolean = column in widths

    fun width(column: FactColumn): Int = widths.getValue(column)
}

/**
 * Sizes the fact columns so that they fill [tableWidth]. Every column first gets what its values need at least: its
 * longest short value, or its header where values can wrap. Then the ID, the releases and the fix releases grow up to
 * their longest value, and Impact takes the rest, so a justification can stand on one line. The optional columns are
 * left out when no entry fills them, or when the table is too narrow for them.
 */
internal fun measureFactColumns(
    entries: List<EntryText>,
    tableWidth: Int,
): FactLayout {
    val filled = OPTIONAL_COLUMNS.filter { column -> entries.any { valueOf(it, column).isNotEmpty() } }
    val all = FactColumn.entries.filter { it !in OPTIONAL_COLUMNS || it in filled }
    val core = FactColumn.entries - OPTIONAL_COLUMNS
    return layOut(entries, tableWidth, all)
        ?: checkNotNull(layOut(entries, tableWidth, core)) { "The core columns fit the narrowest table" }
}

/** The value of [column] for one entry, as one line. The ID column lists every ID. */
private fun valueOf(
    entry: EntryText,
    column: FactColumn,
): String =
    when (column) {
        ID -> entry.ids.joinToString(" ")
        IMPACT -> entry.impact
        DISPOSITION -> entry.disposition
        RELEASES -> entry.releases
        FIXED_IN -> entry.fixedIn
        ECOSYSTEM -> entry.ecosystems.orEmpty()
        REPORTED -> entry.reportedAt.orEmpty()
    }

private fun layOut(
    entries: List<EntryText>,
    tableWidth: Int,
    columns: List<FactColumn>,
): FactLayout? {
    val text = tableWidth - (columns.size + 1) - columns.size * CELL_PADDING
    val widths = columns.associateWith { measureMinimum(entries, it) }.toMutableMap()
    var left = text - widths.values.sum()
    if (left < 0) return null

    listOf(ID, RELEASES, FIXED_IN).forEach { column ->
        val grow = minOf(measureWanted(entries, column) - widths.getValue(column), left).coerceAtLeast(0)
        widths[column] = widths.getValue(column) + grow
        left -= grow
    }
    widths[IMPACT] = widths.getValue(IMPACT) + left
    return FactLayout(columns.associateWith { widths.getValue(it) })
}

private fun measureMinimum(
    entries: List<EntryText>,
    column: FactColumn,
): Int =
    when (column) {
        ID -> minOf(measureLongest(entries, column), MAX_ID_WIDTH)
        RELEASES, FIXED_IN -> column.header.length
        IMPACT, DISPOSITION, ECOSYSTEM, REPORTED -> measureLongest(entries, column)
    }

private fun measureWanted(
    entries: List<EntryText>,
    column: FactColumn,
): Int =
    when (column) {
        ID -> minOf(measureLongest(entries, column), MAX_ID_WIDTH)
        RELEASES, FIXED_IN -> minOf(measureLongest(entries, column), MAX_RELEASES_WIDTH)
        IMPACT, DISPOSITION, ECOSYSTEM, REPORTED -> measureLongest(entries, column)
    }

/** The longest value of [column], at least its header. The IDs stand on lines of their own, so the longest one. */
private fun measureLongest(
    entries: List<EntryText>,
    column: FactColumn,
): Int {
    val values = if (column == ID) entries.flatMap { it.ids } else entries.map { valueOf(it, column) }
    return (values + column.header).maxOf { it.length }
}
