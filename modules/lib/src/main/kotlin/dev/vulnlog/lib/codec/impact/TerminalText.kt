// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.codec.report.sanitize

private const val ESC = "\u001B"

// Mordant writes styles as SGR codes (Select Graphic Rendition), for example ESC [1m for bold.
private const val STYLE_CODE = "$ESC\\[[0-9;]*m"

private val styleCode = Regex(STYLE_CODE)
private val trailingPadding = Regex(" +((?:$STYLE_CODE)*)$")

/** The [text] made safe by [sanitize] and trimmed, or null when nothing is left to show. */
internal fun cleanText(text: String?): String? = text?.let(::sanitize)?.trim()?.takeIf { it.isNotEmpty() }

/**
 * Rendered Mordant output, ready for a terminal or a file. Mordant can give a spanning cell one line more than its
 * text needs, and no row of the table ends blank, so those lines go. Mordant also pads every line to the width of its
 * widget. That padding only adds noise to files and diffs, so it goes too, also in front of closing style codes.
 */
internal fun finishLines(text: String): String {
    val lines = text.lines().map { it.replace(trailingPadding, "$1") }
    return lines
        .filterIndexed { index, _ -> !isExtraBlankLine(lines, index) }
        .joinToString("\n", postfix = "\n")
}

/** A table line whose cells are all empty, right above the border that closes its row. */
private fun isExtraBlankLine(
    lines: List<String>,
    index: Int,
): Boolean {
    val line = lines[index].replace(styleCode, "")
    val next = lines.getOrNull(index + 1)?.replace(styleCode, "").orEmpty()
    val isBlankCellLine = line.length > 2 && line.first() == '│' && line.all { it == ' ' || it == '│' }
    return isBlankCellLine && (next.startsWith("├") || next.startsWith("└"))
}
