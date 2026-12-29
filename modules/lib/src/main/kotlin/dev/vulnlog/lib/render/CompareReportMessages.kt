// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.report.CompareReportFilterRejected
import dev.vulnlog.lib.app.report.CompareReportOutcome
import dev.vulnlog.lib.app.report.CompareReportProjectsDiffer

fun renderCompareReportMessages(outcome: CompareReportOutcome): List<Message> =
    when (outcome) {
        is CompareReportProjectsDiffer, is CompareReportFilterRejected -> emptyList()

        is CompareReportOutcome.Generated -> renderFilterResolution(outcome.report.filter)
    }

fun renderCompareReportFailure(failed: CompareReportOutcome.Failed): List<Failure> =
    when (failed) {
        is CompareReportProjectsDiffer -> listOf(renderProjectsDiffer(failed))
        is CompareReportFilterRejected -> renderFilterProblems(failed.problems)
    }
