// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

enum class CompareReportFormat(
    val token: String,
    val fileExtension: String,
) {
    TABLE("table", "txt"),
    JSON("json", "json"),
    ;

    companion object {
        fun fromToken(token: String): CompareReportFormat =
            entries.firstOrNull { it.token == token.lowercase() }
                ?: throw IllegalArgumentException(
                    "Unknown compare report format '$token'. Valid values: ${entries.joinToString(", ") { it.token }}.",
                )
    }
}
