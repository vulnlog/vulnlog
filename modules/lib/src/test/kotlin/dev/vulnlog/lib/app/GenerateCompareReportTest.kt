// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.app.report.CompareReportFilterRejected
import dev.vulnlog.lib.app.report.CompareReportFormat
import dev.vulnlog.lib.app.report.CompareReportOutcome
import dev.vulnlog.lib.app.report.CompareReportProjectsDiffer
import dev.vulnlog.lib.app.report.CompareReportRequest
import dev.vulnlog.lib.app.report.generateCompareReport
import dev.vulnlog.lib.codec.compare.CompareReportEncoder
import dev.vulnlog.lib.core.filter.FilterProblem
import dev.vulnlog.lib.core.reporting.CompareSummary
import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.document.validation.ValidVulnlogProject
import dev.vulnlog.lib.document.yaml.YamlWriter
import dev.vulnlog.lib.fixtures.cve
import dev.vulnlog.lib.fixtures.release
import dev.vulnlog.lib.fixtures.releaseEntry
import dev.vulnlog.lib.fixtures.tag
import dev.vulnlog.lib.fixtures.vulnerability
import dev.vulnlog.lib.fixtures.vulnlogFile
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VulnerabilityEntry
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.nio.file.Path
import java.time.Instant

private val ACME = Project("Acme Corp", "Acme Shop", "Acme Product Security Team")
private val REQUEST =
    CompareReportRequest(
        format = CompareReportFormat.TABLE,
        generatedAt = Instant.parse("2026-05-02T10:30:00Z"),
        vulnlogVersion = "1.2.3-test",
    )

private fun entry(
    id: String,
    severity: Severity = Severity.HIGH,
): VulnerabilityEntry =
    vulnerability(
        id = cve(id),
        releases = listOf(release("1.0.0")),
        verdict = Verdict.Affected(severity),
        analysis = "reviewed",
    )

private val shared = entry("CVE-2026-0001")
private val older = entry("CVE-2026-0002", Severity.LOW)
private val newer = entry("CVE-2026-0002", Severity.HIGH)

/** Only loading a YAML document creates a [ValidVulnlogProject]. */
private fun loadProject(
    path: String,
    vararg vulnerabilities: VulnerabilityEntry,
    project: Project = ACME,
): ValidVulnlogProject {
    val file =
        vulnlogFile(
            project = project,
            releases = listOf(releaseEntry("1.0.0")),
            vulnerabilities = vulnerabilities.toList(),
        )
    val document = InputDocument(YamlWriter.write(file), path.substringAfterLast('/'), Path.of(path))
    return validateDocument(document).shouldBeInstanceOf<ValidationOutcome.Ok<ValidVulnlogProject>>().project
}

class GenerateCompareReportTest :
    FunSpec({

        test("lists only the vulnerabilities that differ, but counts all") {
            val projects = listOf(loadProject("3.vl.yaml", shared, older), loadProject("4.vl.yaml", shared, newer))

            val outcome = generateCompareReport(projects, REQUEST)

            val report = outcome.shouldBeInstanceOf<CompareReportOutcome.Generated>().report
            report.vulnerabilities.map { it.primaryId } shouldContainExactly listOf(cve("CVE-2026-0002"))
            report.summary shouldBe CompareSummary(compared = 2, differing = 1)
        }

        test("lists every vulnerability on request") {
            val projects = listOf(loadProject("3.vl.yaml", shared, older), loadProject("4.vl.yaml", shared, newer))

            val outcome = generateCompareReport(projects, REQUEST.copy(listAll = true))

            val report = outcome.shouldBeInstanceOf<CompareReportOutcome.Generated>().report
            report.vulnerabilities.map { it.primaryId } shouldContainExactly
                listOf(cve("CVE-2026-0001"), cve("CVE-2026-0002"))
        }

        test("counts only what the filter selects") {
            val projects = listOf(loadProject("3.vl.yaml", shared, older), loadProject("4.vl.yaml", shared, newer))

            val outcome = generateCompareReport(projects, REQUEST.copy(vulnIds = setOf("cve-2026-0001")))

            val report = outcome.shouldBeInstanceOf<CompareReportOutcome.Generated>().report
            report.summary shouldBe CompareSummary(compared = 1, differing = 0)
            report.filter.vulnIds shouldBe setOf(cve("CVE-2026-0001"))
        }

        test("encodes the report in the requested format") {
            val projects = listOf(loadProject("3.vl.yaml", older), loadProject("4.vl.yaml", newer))

            val outcomes =
                CompareReportFormat.entries
                    .map { format -> generateCompareReport(projects, REQUEST.copy(format = format)) }
                    .map { it.shouldBeInstanceOf<CompareReportOutcome.Generated>() }

            outcomes.map { it.content } shouldContainExactly
                listOf(
                    CompareReportEncoder.encodeToTable(outcomes.first().report),
                    CompareReportEncoder.encodeToJson(outcomes.first().report),
                )
        }

        test("names a file by its path only when another one has the same file name") {
            val projects =
                listOf(
                    loadProject("line-3/vulnlog.yaml", shared),
                    loadProject("line-4/vulnlog.yaml", shared),
                    loadProject("line-5/acme.vl.yaml", shared),
                )

            val outcome = generateCompareReport(projects, REQUEST)

            val report = outcome.shouldBeInstanceOf<CompareReportOutcome.Generated>().report
            report.inputs shouldContainExactly listOf("line-3/vulnlog.yaml", "line-4/vulnlog.yaml", "acme.vl.yaml")
        }

        test("refuses files of different projects, before it looks at the filter") {
            val other = Project("Other Corp", "Other App", "Other Security Team")
            val projects = listOf(loadProject("3.vl.yaml", shared), loadProject("4.vl.yaml", shared, project = other))

            val outcome = generateCompareReport(projects, REQUEST.copy(tags = setOf("web")))

            outcome shouldBe CompareReportProjectsDiffer(listOf(ACME, other))
        }

        test("rejects a tag and an ID that no file has, both at once") {
            val projects = listOf(loadProject("3.vl.yaml", shared), loadProject("4.vl.yaml", shared))
            val request = REQUEST.copy(tags = setOf("web"), vulnIds = setOf("CVE-2099-0001"))

            val outcome = generateCompareReport(projects, request)

            outcome shouldBe
                CompareReportFilterRejected(
                    listOf(
                        FilterProblem.UnknownTags(listOf(tag("web")), emptyList()),
                        FilterProblem.UnknownVulnIds(listOf("CVE-2099-0001")),
                    ),
                )
        }
    })
