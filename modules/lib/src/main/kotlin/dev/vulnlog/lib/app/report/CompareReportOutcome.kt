// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import dev.vulnlog.lib.core.reporting.CompareReport

sealed interface CompareReportOutcome {
    sealed interface Failed : CompareReportOutcome

    data class Generated(
        val report: CompareReport,
        val content: String,
    ) : CompareReportOutcome
}
