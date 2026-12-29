// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare

import dev.vulnlog.lib.codec.readOrUpdateGolden
import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.reporting.CompareReport
import dev.vulnlog.lib.core.reporting.summarizeComparison
import dev.vulnlog.lib.fixtures.cve
import dev.vulnlog.lib.fixtures.ghsa
import dev.vulnlog.lib.fixtures.release
import dev.vulnlog.lib.fixtures.tag
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.ComparedEntry
import dev.vulnlog.lib.model.reporting.ComparedVulnerability
import dev.vulnlog.lib.model.reporting.Difference
import dev.vulnlog.lib.model.reporting.FileEntries
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.time.Instant

private const val OLD_LINE = "acme-shop-3.vl.yaml"
private const val NEW_LINE = "acme-shop.vl.yaml"

private val open = entry(WorkState.OPEN, disposition = Disposition.WILL_FIX)
private val accepted = entry(WorkState.ACCEPTED, disposition = Disposition.WONT_FIX)
private val notApplicable =
    entry(WorkState.NOT_APPLICABLE, Impact.NotAffected(VexJustification.VULNERABLE_CODE_NOT_PRESENT))

private fun entry(
    state: WorkState,
    impact: Impact = Impact.Affected(Severity.HIGH),
    disposition: Disposition? = null,
    fixedIn: String? = null,
) = ComparedEntry(
    primaryId = cve("CVE-2026-0001"),
    state = state,
    impact = impact,
    disposition = disposition,
    fixedIn = fixedIn?.let(::release),
    analysis = "Reviewed.",
)

private fun compared(
    id: String,
    old: List<ComparedEntry>,
    new: List<ComparedEntry>,
    differences: Set<Difference> = emptySet(),
    aliases: Set<VulnId> = emptySet(),
) = ComparedVulnerability(
    primaryId = cve(id),
    aliases = aliases,
    entriesByFile =
        listOf(
            FileEntries(OLD_LINE, old.map { it.copy(primaryId = cve(id)) }),
            FileEntries(NEW_LINE, new.map { it.copy(primaryId = cve(id)) }),
        ),
    differences = differences,
)

private fun report(vararg vulnerabilities: ComparedVulnerability) =
    CompareReport(
        project = Project("Acme Corp", "Acme Shop", "Acme Product Security Team"),
        inputs = listOf(OLD_LINE, NEW_LINE),
        vulnerabilities = vulnerabilities.toList(),
        summary = summarizeComparison(vulnerabilities.toList()),
        listAll = true,
        filter = ResolvedFilter(tags = setOf(tag("web"), tag("cli")), vulnIds = setOf(cve("CVE-2026-0001"))),
        generatedAt = Instant.parse("2026-05-02T10:30:00.123Z"),
        vulnlogVersion = "1.2.3-test",
    )

class CompareReportEncoderTest :
    FunSpec({

        test("the table aligns one column per file and names every reason in a fixed order") {
            val fixed = entry(WorkState.RESOLVED, fixedIn = "3.9.1")
            val report =
                report(
                    compared(
                        "CVE-2021-23337",
                        listOf(notApplicable),
                        listOf(accepted),
                        setOf(Difference.ANALYSIS, Difference.VERDICT),
                    ),
                    compared("CVE-2022-42889", listOf(fixed), listOf(open), setOf(Difference.FIX)),
                    compared("CVE-2019-10744", listOf(open), emptyList(), setOf(Difference.MISSING)),
                    compared("CVE-2024-3094", listOf(open), listOf(open)),
                )

            val table = CompareReportEncoder.encodeToTable(report)

            table shouldBe
                """
                ID              acme-shop-3.vl.yaml  acme-shop.vl.yaml  Difference
                CVE-2021-23337  not applicable       accepted           verdict, analysis
                CVE-2022-42889  resolved in 3.9.1    open               fix
                CVE-2019-10744  open                 -                  missing
                CVE-2024-3094   open                 open

                4 vulnerabilities compared, 3 differ

                """.trimIndent()
        }

        test("the table lists each state once when a file has several entries") {
            val report =
                report(compared("CVE-2026-0001", listOf(open, accepted, open), listOf(open), setOf(Difference.FIX)))

            val table = CompareReportEncoder.encodeToTable(report)

            table shouldBe
                """
                ID             acme-shop-3.vl.yaml  acme-shop.vl.yaml  Difference
                CVE-2026-0001  open, accepted       open               fix

                1 vulnerability compared, 1 differs

                """.trimIndent()
        }

        test("the table without rows is only the counts") {
            val table = CompareReportEncoder.encodeToTable(report())

            table shouldBe "0 vulnerabilities compared, 0 differ\n"
        }

        test("the table drops escape sequences and keeps a row on one line") {
            val hostile = entry(WorkState.RESOLVED, fixedIn = "\u001B[2J3.9\n1")
            val report = report(compared("CVE-2026-0001", listOf(hostile), listOf(open), setOf(Difference.FIX)))

            val row = CompareReportEncoder.encodeToTable(report).lines()[1]

            row shouldBe "CVE-2026-0001  resolved in 3.9 1    open               fix"
        }

        test("matches golden JSON snapshot") {
            val fixed = entry(WorkState.RESOLVED, disposition = Disposition.WILL_FIX, fixedIn = "3.9.1")
            val report =
                report(
                    compared(
                        "CVE-2026-0001",
                        listOf(fixed),
                        listOf(notApplicable),
                        setOf(Difference.FIX, Difference.VERDICT),
                        aliases = setOf(ghsa("GHSA-aaaa-bbbb-cccc")),
                    ),
                    compared("CVE-2026-0002", listOf(open), emptyList(), setOf(Difference.MISSING)),
                )

            val actual = CompareReportEncoder.encodeToJson(report)

            actual shouldBe readOrUpdateGolden("golden-compare-report.json", actual)
        }
    })
