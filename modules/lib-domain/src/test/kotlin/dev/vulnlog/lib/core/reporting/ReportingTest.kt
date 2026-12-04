// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.fixtures.purl
import dev.vulnlog.lib.fixtures.vulnerability
import dev.vulnlog.lib.fixtures.vulnlogFile
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Purl
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.VulnerabilityEntry
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import java.time.LocalDate

private val releaseV1 = Release("v1.0")
private val releaseV2 = Release("v2.0")
private val releaseV3 = Release("v3.0")
private val cve1 = VulnId.Cve("CVE-2024-0001")
private val cve2 = VulnId.Cve("CVE-2024-0002")
private val ghsa1 = VulnId.Ghsa("GHSA-1234-5678-abcd")

private fun collected(vulnerability: VulnerabilityEntry): ImpactEntry =
    collectImpactEntries(vulnlogFile(vulnerabilities = listOf(vulnerability))).single()

private fun impactEntry(
    primaryId: VulnId = cve1,
    state: WorkState = WorkState.OPEN,
    aliases: Set<VulnId> = emptySet(),
    impact: Impact = Impact.NotAffected(VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH),
    disposition: Disposition? = null,
    analysis: String? = "not affected",
    reportFor: Set<Release> = setOf(releaseV1),
    fixedIn: Set<Release> = emptySet(),
    shortDescription: String? = null,
    packages: Set<Purl> = emptySet(),
    name: String? = null,
    tags: Set<Tag> = emptySet(),
    resolutions: Set<Resolution> = emptySet(),
    reports: Set<ReportEntry> = emptySet(),
    analyzedAt: LocalDate? = null,
) = ImpactEntry(
    primaryId = primaryId,
    state = state,
    aliases = aliases,
    name = name,
    shortDescription = shortDescription,
    packages = packages,
    tags = tags,
    reports = reports,
    impact = impact,
    disposition = disposition,
    analysis = analysis,
    analyzedAt = analyzedAt,
    reportFor = reportFor,
    fixedIn = fixedIn,
    resolutions = resolutions,
)

class ReportingTest :
    FunSpec({

        context("collectImpactEntries") {

            test("keeps the primary id apart from its aliases") {
                val vulnerability = vulnerability(id = cve1, aliases = listOf(ghsa1))

                val entry = collected(vulnerability)

                entry.primaryId shouldBe cve1
                entry.aliases shouldBe setOf(ghsa1)
            }

            test("carries the packages") {
                val packages = listOf(purl("pkg:npm/lodash@4.17.20"), purl("pkg:apk/alpine/musl@1.2.6-r2"))

                val entry = collected(vulnerability(id = cve1, packages = packages))

                entry.packages shouldBe packages.toSet()
            }

            test("carries the name, the tags, the reports and the analysis date") {
                val report = ReportEntry(ReporterType.TRIVY, at = LocalDate.of(2026, 11, 14))
                val vulnerability =
                    vulnerability(
                        id = cve1,
                        name = "Log4Shell",
                        tags = listOf(Tag("cli"), Tag("web")),
                        reports = listOf(report),
                        analyzedAt = LocalDate.of(2026, 11, 15),
                    )

                val entry = collected(vulnerability)

                entry.name shouldBe "Log4Shell"
                entry.tags shouldBe setOf(Tag("cli"), Tag("web"))
                entry.reports shouldBe setOf(report)
                entry.analyzedAt shouldBe LocalDate.of(2026, 11, 15)
            }

            test("takes the fix release and the resolution, and none without one") {
                val resolution = Resolution(release = releaseV2, note = "Updated lib")
                val fixed = vulnerability(id = cve1, resolution = resolution)
                val unfixed = vulnerability(id = cve2)

                val entries = listOf(fixed, unfixed).map(::collected)

                entries.map { it.fixedIn } shouldContainExactly listOf(setOf(releaseV2), emptySet())
                entries.map { it.resolutions } shouldContainExactly listOf(setOf(resolution), emptySet())
            }

            test("carries the state, the impact and the stated disposition") {
                val verdict = Verdict.Affected(Severity.LOW, Disposition.WONT_FIX)

                val entry = collected(vulnerability(id = cve1, verdict = verdict))

                entry.state shouldBe WorkState.ACCEPTED
                entry.impact shouldBe Impact.Affected(Severity.LOW)
                entry.disposition shouldBe Disposition.WONT_FIX
            }

            test("a not affected entry carries its justification and no disposition") {
                val justification = VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH

                val entry = collected(vulnerability(id = cve1, verdict = Verdict.NotAffected(justification)))

                entry.impact shouldBe Impact.NotAffected(justification)
                entry.disposition.shouldBeNull()
            }

            test("leaves the disposition empty when the intent is not stated") {
                val vulnerability = vulnerability(id = cve1, verdict = Verdict.Affected(Severity.LOW))

                val entry = collected(vulnerability)

                entry.disposition.shouldBeNull()
            }
        }

        context("mergeImpactEntries") {

            test("merges the rows of one vulnerability, uniting aliases, packages, tags, releases and fixes") {
                val lodash = purl("pkg:npm/lodash@4.17.20")
                val musl = purl("pkg:apk/alpine/musl@1.2.6-r2")
                val fixV1 = Resolution(release = releaseV1)
                val fixV3 = Resolution(release = releaseV3, note = "Updated musl")
                val entries =
                    listOf(
                        impactEntry(
                            reportFor = setOf(releaseV1),
                            fixedIn = setOf(releaseV1),
                            resolutions = setOf(fixV1),
                            packages = setOf(lodash),
                            tags = setOf(Tag("web")),
                        ),
                        impactEntry(aliases = setOf(ghsa1), reportFor = setOf(releaseV2), tags = setOf(Tag("cli"))),
                        impactEntry(
                            reportFor = setOf(releaseV3),
                            fixedIn = setOf(releaseV3),
                            resolutions = setOf(fixV3),
                            packages = setOf(musl),
                        ),
                    )

                val merged = mergeImpactEntries(entries)

                merged shouldContainExactly
                    listOf(
                        impactEntry(
                            aliases = setOf(ghsa1),
                            reportFor = setOf(releaseV1, releaseV2, releaseV3),
                            fixedIn = setOf(releaseV1, releaseV3),
                            resolutions = setOf(fixV1, fixV3),
                            packages = setOf(lodash, musl),
                            tags = setOf(Tag("web"), Tag("cli")),
                        ),
                    )
            }

            test("unites the reports and keeps the latest analysis date") {
                val trivy = ReportEntry(ReporterType.TRIVY)
                val snyk = ReportEntry(ReporterType.SNYK)
                val entries =
                    listOf(
                        impactEntry(reports = setOf(trivy), analyzedAt = LocalDate.of(2026, 3, 1)),
                        impactEntry(reports = setOf(snyk), analyzedAt = LocalDate.of(2026, 11, 14)),
                        impactEntry(reports = setOf(trivy), analyzedAt = null),
                    )

                val merged = mergeImpactEntries(entries).single()

                merged.reports shouldBe setOf(trivy, snyk)
                merged.analyzedAt shouldBe LocalDate.of(2026, 11, 14)
            }

            test("takes the first short description and the first name found") {
                val entries =
                    listOf(
                        impactEntry(shortDescription = null, name = "Log4Shell"),
                        impactEntry(shortDescription = "RCE in lib", name = "Other"),
                    )

                val merged = mergeImpactEntries(entries).single()

                merged.shortDescription shouldBe "RCE in lib"
                merged.name shouldBe "Log4Shell"
            }

            test("keeps rows apart that disagree on state, impact, disposition or analysis") {
                val disagreeing =
                    listOf(
                        impactEntry(state = WorkState.OPEN) to impactEntry(state = WorkState.RESOLVED),
                        impactEntry(impact = Impact.Affected(Severity.HIGH)) to impactEntry(impact = Impact.Unknown),
                        impactEntry(disposition = Disposition.WILL_FIX) to
                            impactEntry(disposition = Disposition.WONT_FIX),
                        impactEntry(analysis = "not reachable") to impactEntry(analysis = "mitigated by WAF"),
                    )

                val merged = disagreeing.map { (first, second) -> mergeImpactEntries(listOf(first, second)) }

                merged.forEach { it shouldHaveSize 2 }
            }

            test("keeps different vulnerabilities apart") {
                val entries = listOf(impactEntry(primaryId = cve1), impactEntry(primaryId = cve2))

                val merged = mergeImpactEntries(entries)

                merged shouldBe entries
            }
        }

        context("sharedProject") {

            test("returns the project every file declares") {
                val files = listOf(vulnlogFile(), vulnlogFile())

                val project = sharedProject(files)

                project shouldBe vulnlogFile().project
            }

            test("returns none when the files declare different projects") {
                val files = listOf(vulnlogFile(), vulnlogFile(project = Project("other-org", "other", "other-author")))

                val project = sharedProject(files)

                project.shouldBeNull()
            }
        }
    })
