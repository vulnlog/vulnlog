// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact.dto

data class ReportDto(
    val reporter: String,
    /** ISO 8601 date. */
    val at: String?,
    /** Where the report came from, as the file describes it. Always set for the reporter `other`. */
    val source: String?,
)
