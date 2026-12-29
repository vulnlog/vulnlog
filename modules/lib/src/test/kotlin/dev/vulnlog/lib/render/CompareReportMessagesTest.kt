// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.report.CompareReportFilterRejected
import dev.vulnlog.lib.app.report.CompareReportOutcome
import dev.vulnlog.lib.app.report.CompareReportProjectsDiffer
import dev.vulnlog.lib.core.filter.FilterProblem
import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.reporting.CompareReport
import dev.vulnlog.lib.core.reporting.CompareSummary
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Tag
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import java.time.Instant

private val ACME = Project("Acme Corp", "Acme Shop", "Acme Product Security Team")

class CompareReportMessagesTest :
    FunSpec({

        test("reports the filter verbosely") {
            val report =
                CompareReport(
                    project = ACME,
                    inputs = listOf("a.vl.yaml", "b.vl.yaml"),
                    vulnerabilities = emptyList(),
                    summary = CompareSummary(compared = 0, differing = 0),
                    listAll = false,
                    filter = ResolvedFilter(tags = setOf(Tag("app"))),
                    generatedAt = Instant.EPOCH,
                    vulnlogVersion = "1.2.3",
                )

            val messages = renderCompareReportMessages(CompareReportOutcome.Generated(report, ""))

            messages shouldContainExactly listOf(Message.Verbose("tag filter matched tags: app"))
        }

        test("a failed run reports nothing besides its failure") {
            val failed = listOf(CompareReportProjectsDiffer(emptyList()), CompareReportFilterRejected(emptyList()))

            val messages = failed.flatMap(::renderCompareReportMessages)

            messages.shouldBeEmpty()
        }

        test("words differing projects and a rejected filter like the other reports") {
            val problems = listOf(FilterProblem.BlankVulnId)
            val differ = CompareReportProjectsDiffer(listOf(ACME, ACME.copy(name = "Other")))

            val failures = listOf(differ, CompareReportFilterRejected(problems)).map(::renderCompareReportFailure)

            failures shouldBe listOf(listOf(renderProjectsDiffer(differ)), renderFilterProblems(problems))
        }
    })
