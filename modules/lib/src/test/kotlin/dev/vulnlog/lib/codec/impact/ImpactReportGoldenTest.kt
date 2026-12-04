// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.codec.readOrUpdateGolden
import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.reporting.ImpactReport
import dev.vulnlog.lib.fixtures.purl
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VerdictKind
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.time.Instant
import java.time.LocalDate

/** Pins the bytes of every view of one report. The JSON is an API, so a changed golden JSON is a changed contract. */
class ImpactReportGoldenTest :
    FunSpec({
        test("matches golden HTML snapshot") {
            val actual = ImpactReportEncoder.encodeToHtml(goldenFixture())

            actual shouldBe readOrUpdateGolden("golden-vulnlog-report-simple.html", actual)
        }

        test("matches golden JSON snapshot") {
            val actual = ImpactReportEncoder.encodeToJson(goldenFixture())

            actual shouldBe readOrUpdateGolden("golden-impact-report.json", actual)
        }

        test("matches golden table snapshot") {
            val actual = ImpactReportEncoder.encodeToTable(goldenFixture(), TextLayout.PLAIN)

            actual shouldBe readOrUpdateGolden("golden-impact-report-table.txt", actual)
        }
    })

private fun goldenFixture() =
    ImpactReport(
        project = Project("Acme Corp", "Acme Web App", "Security Team"),
        entries =
            listOf(
                ImpactEntry(
                    primaryId = VulnId.Cve("CVE-2026-1111"),
                    state = WorkState.OPEN,
                    aliases = setOf(VulnId.Ghsa("GHSA-aaaa-bbbb-cccc")),
                    name = "Example4Shell",
                    shortDescription = "Critical RCE in example-lib",
                    packages = setOf(purl("pkg:npm/example-lib@2.3.0"), purl("pkg:npm/%40acme/example-lib-core@2.3.0")),
                    tags = setOf(Tag("production"), Tag("frontend")),
                    reports = setOf(ReportEntry(ReporterType.TRIVY, at = LocalDate.of(2026, 3, 30))),
                    impact = Impact.Affected(Severity.CRITICAL),
                    disposition = Disposition.WILL_FIX,
                    analysis = "Confirmed exploitable on the public ingress path; patch in progress.",
                    analyzedAt = LocalDate.of(2026, 4, 1),
                    reportFor = setOf(Release("1.0.0"), Release("1.1.0")),
                    fixedIn = setOf(Release("1.2.0")),
                    resolutions = setOf(Resolution(Release("1.2.0"), note = "Upgrade example-lib to 2.4.0.")),
                ),
                ImpactEntry(
                    primaryId = VulnId.Cve("CVE-2026-2222"),
                    state = WorkState.NOT_APPLICABLE,
                    aliases = emptySet(),
                    name = null,
                    shortDescription = null,
                    packages = setOf(purl("pkg:maven/com.acme/xml-utils@1.4.0")),
                    tags = setOf(Tag("backend")),
                    reports = setOf(ReportEntry(ReporterType.OTHER, source = "Customer pentest")),
                    impact = Impact.NotAffected(VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH),
                    disposition = null,
                    analysis = null,
                    analyzedAt = null,
                    reportFor = setOf(Release("1.1.0")),
                    fixedIn = emptySet(),
                    resolutions = emptySet(),
                ),
                ImpactEntry(
                    primaryId = VulnId.Cve("CVE-2026-3333"),
                    state = WorkState.RESOLVED,
                    aliases = emptySet(),
                    name = null,
                    shortDescription = "DoS via large payload",
                    packages = setOf(purl("pkg:deb/debian/libssl3@3.0.11-1?arch=amd64")),
                    tags = emptySet(),
                    reports = setOf(ReportEntry(ReporterType.SNYK, at = LocalDate.of(2026, 3, 1))),
                    impact = Impact.Affected(Severity.MEDIUM),
                    disposition = null,
                    analysis = "Mitigated by request size limits at the edge.",
                    analyzedAt = LocalDate.of(2026, 3, 2),
                    reportFor = setOf(Release("1.0.0")),
                    fixedIn = setOf(Release("1.0.1")),
                    resolutions =
                        setOf(
                            Resolution(
                                release = Release("1.0.1"),
                                at = LocalDate.of(2026, 4, 2),
                                ref = "https://example.com/issues/42",
                                note = "Limited the request size.",
                            ),
                        ),
                ),
                ImpactEntry(
                    primaryId = VulnId.Cve("CVE-2026-4444"),
                    state = WorkState.ACCEPTED,
                    aliases = emptySet(),
                    name = null,
                    shortDescription = "Prototype pollution in a build-time helper",
                    packages = setOf(purl("pkg:npm/build-helper@0.9.1")),
                    tags = emptySet(),
                    reports = emptySet(),
                    impact = Impact.Affected(Severity.HIGH),
                    disposition = Disposition.WONT_FIX,
                    analysis = "Build-time only; no upstream fix and no runtime exposure.",
                    analyzedAt = null,
                    reportFor = setOf(Release("1.1.0")),
                    fixedIn = emptySet(),
                    resolutions = emptySet(),
                ),
                ImpactEntry(
                    primaryId = VulnId.Cve("CVE-2026-5555"),
                    state = WorkState.UNDER_INVESTIGATION,
                    aliases = emptySet(),
                    name = null,
                    shortDescription = "Unbounded recursion in the XML parser",
                    packages = emptySet(),
                    tags = emptySet(),
                    reports = setOf(ReportEntry(ReporterType.GRYPE)),
                    impact = Impact.Unknown,
                    disposition = null,
                    analysis = null,
                    analyzedAt = null,
                    reportFor = setOf(Release("1.1.0")),
                    fixedIn = emptySet(),
                    resolutions = emptySet(),
                ),
            ),
        generatedAt = Instant.parse("2026-05-02T10:30:00Z"),
        vulnlogVersion = "1.2.3-test",
        inputs = listOf("frontend.vl", "backend.vl"),
        filter =
            ResolvedFilter(
                reporter = ReporterType.TRIVY,
                releases = setOf(Release("1.0.0"), Release("1.1.0")),
                tags = setOf(Tag("production")),
                states = setOf(WorkState.OPEN, WorkState.ACCEPTED),
                verdicts = setOf(VerdictKind.AFFECTED),
                dispositions = setOf(Disposition.WONT_FIX),
                ecosystems = setOf(Ecosystem("npm")),
            ),
        asOf = Release("1.1.0"),
    )
