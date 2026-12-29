// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.reporting.ComparedVulnerability
import java.time.Instant

data class CompareReport(
    val project: Project,
    val inputs: List<String>,
    val vulnerabilities: List<ComparedVulnerability>,
    val summary: CompareSummary,
    val listAll: Boolean,
    val filter: ResolvedFilter,
    val generatedAt: Instant,
    val vulnlogVersion: String,
)

data class CompareSummary(
    val compared: Int,
    val differing: Int,
)
