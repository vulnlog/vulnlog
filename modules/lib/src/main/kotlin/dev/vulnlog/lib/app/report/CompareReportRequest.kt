// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import java.time.Instant

data class CompareReportRequest(
    val tags: Set<String> = emptySet(),
    val vulnIds: Set<String> = emptySet(),
    val listAll: Boolean = false,
    val format: CompareReportFormat,
    val generatedAt: Instant,
    val vulnlogVersion: String,
)
