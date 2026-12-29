// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.fixtures.cve
import dev.vulnlog.lib.fixtures.ghsa
import dev.vulnlog.lib.fixtures.purl
import dev.vulnlog.lib.fixtures.release
import dev.vulnlog.lib.fixtures.report
import dev.vulnlog.lib.fixtures.resolution
import dev.vulnlog.lib.fixtures.tag
import dev.vulnlog.lib.fixtures.vulnerability
import dev.vulnlog.lib.fixtures.vulnlogFile
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.VulnerabilityEntry
import dev.vulnlog.lib.model.reporting.ComparedEntry
import dev.vulnlog.lib.model.reporting.Difference
import dev.vulnlog.lib.model.reporting.FileEntries
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import java.time.LocalDate

private val cve1 = cve("CVE-2026-0001")
private val cve2 = cve("CVE-2026-0002")
private val cve3 = cve("CVE-2026-0003")
private val ghsa1 = ghsa("GHSA-aaaa-bbbb-cccc")

private val high = Verdict.Affected(Severity.HIGH)
private val accepted = Verdict.Affected(Severity.HIGH, Disposition.WONT_FIX)
private val notReachable = Verdict.NotAffected(VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH)
private val notPresent = Verdict.NotAffected(VexJustification.VULNERABLE_CODE_NOT_PRESENT)

private fun file(
    name: String,
    vararg vulnerabilities: VulnerabilityEntry,
): NamedVulnlogFile = NamedVulnlogFile(name, vulnlogFile(vulnerabilities = vulnerabilities.toList()))

private fun differencesBetween(vararg entries: VulnerabilityEntry): Set<Difference> =
    compareVulnerabilities(entries.mapIndexed { index, entry -> file("$index", entry) }).single().differences

class CompareVulnerabilitiesTest :
    FunSpec({

        context("differences") {

            listOf(
                "an affected and a not affected verdict" to (high to notReachable),
                "a missing verdict" to (high to Verdict.UnderInvestigation),
                "another severity" to (high to Verdict.Affected(Severity.LOW)),
                "another justification" to (notReachable to notPresent),
                "a not affected verdict and an accepted risk" to (notReachable to accepted),
            ).forEach { (case, verdicts) ->
                test("$case is a different verdict only") {
                    val (first, second) = verdicts

                    val differences =
                        differencesBetween(
                            vulnerability(cve1, verdict = first),
                            vulnerability(cve1, verdict = second),
                        )

                    differences shouldBe setOf(Difference.VERDICT)
                }
            }

            test("another disposition of affected entries, also an unstated one, is a different disposition") {
                val willFix = Verdict.Affected(Severity.HIGH, Disposition.WILL_FIX)

                val differences =
                    listOf(accepted to willFix, accepted to high).map { (first, second) ->
                        differencesBetween(
                            vulnerability(cve1, verdict = first),
                            vulnerability(cve1, verdict = second),
                        )
                    }

                differences shouldContainExactly List(2) { setOf(Difference.DISPOSITION) }
            }

            test("a resolution in one file only is a different fix") {
                val fixed = vulnerability(cve1, verdict = high, resolution = resolution("3.9.1"))
                val open = vulnerability(cve1, verdict = high)

                val differences = differencesBetween(fixed, open)

                differences shouldBe setOf(Difference.FIX)
            }

            test("another text of the analysis, also none, is a different analysis") {
                val analysed = vulnerability(cve1, analysis = "Not reachable.")

                val differences =
                    listOf("Not reachable at all.", null).map { analysis ->
                        differencesBetween(analysed, vulnerability(cve1, analysis = analysis))
                    }

                differences shouldContainExactly List(2) { setOf(Difference.ANALYSIS) }
            }

            test("line breaks and spaces do not make an analysis different") {
                val folded = vulnerability(cve1, analysis = "Not reachable\n  from the server.\n")
                val oneLine = vulnerability(cve1, analysis = "Not reachable from the server.")

                val differences = differencesBetween(folded, oneLine)

                differences.shouldBeEmpty()
            }

            test("a file without the entry is a missing entry and hides no other difference") {
                val files =
                    listOf(
                        file("2.x"),
                        file("3.x", vulnerability(cve1, verdict = high)),
                        file("4.x", vulnerability(cve1, verdict = notReachable)),
                    )

                val compared = compareVulnerabilities(files).single()

                compared.differences shouldBe setOf(Difference.MISSING, Difference.VERDICT)
            }

            test("what differs between release lines by nature is no difference") {
                val older =
                    vulnerability(
                        cve1,
                        releases = listOf(release("3.9.0")),
                        packages = listOf(purl("pkg:npm/lodash@4.17.19")),
                        reports = listOf(report(ReporterType.TRIVY)),
                        tags = listOf(tag("backend")),
                        analyzedAt = LocalDate.of(2026, 3, 1),
                        resolution = resolution("3.9.1", note = "Updated lodash"),
                        verdict = high,
                    )
                val newer =
                    vulnerability(
                        cve1,
                        releases = listOf(release("4.2.0")),
                        packages = listOf(purl("pkg:npm/lodash@4.17.20")),
                        reports = listOf(report(ReporterType.SNYK)),
                        resolution = resolution("4.3.0"),
                        verdict = high,
                    )

                val differences = differencesBetween(older, newer)

                differences.shouldBeEmpty()
            }
        }

        context("matching") {

            test("shows what each file says about the vulnerability, in the order of the files") {
                val fixed =
                    vulnerability(cve1, verdict = high, resolution = resolution("3.9.1"), analysis = "Reachable.")

                val compared = compareVulnerabilities(listOf(file("3.x", fixed), file("4.x"))).single()

                compared.entriesByFile shouldContainExactly
                    listOf(
                        FileEntries(
                            "3.x",
                            listOf(
                                ComparedEntry(
                                    primaryId = cve1,
                                    state = WorkState.RESOLVED,
                                    impact = Impact.Affected(Severity.HIGH),
                                    disposition = null,
                                    fixedIn = release("3.9.1"),
                                    analysis = "Reachable.",
                                ),
                            ),
                        ),
                        FileEntries("4.x", emptyList()),
                    )
            }

            test("matches an ID with an alias in another case, and shows the first ID") {
                val byCve = vulnerability(cve1, aliases = listOf(ghsa1))
                val byGhsa = vulnerability(ghsa("ghsa-AAAA-bbbb-cccc"))

                val compared = compareVulnerabilities(listOf(file("3.x", byCve), file("4.x", byGhsa))).single()

                compared.primaryId shouldBe cve1
                compared.aliases shouldBe setOf(ghsa1)
                compared.differences.shouldBeEmpty()
            }

            test("matches entries that only the aliases of a third file connect, whatever the order") {
                val byCve = file("2.x", vulnerability(cve1))
                val byGhsa = file("3.x", vulnerability(ghsa1))
                val both = file("4.x", vulnerability(cve1, aliases = listOf(ghsa1)))

                val counts =
                    listOf(listOf(byCve, byGhsa, both), listOf(both, byGhsa, byCve))
                        .map { files -> compareVulnerabilities(files).size }

                counts shouldContainExactly listOf(1, 1)
            }

            test("keeps both entries of a file that another file treats as one vulnerability") {
                val apart = file("3.x", vulnerability(cve1, verdict = high), vulnerability(cve2, verdict = notPresent))
                val together = file("4.x", vulnerability(cve1, aliases = listOf(cve2), verdict = high))

                val compared = compareVulnerabilities(listOf(apart, together)).single()

                compared.entriesByFile.map { it.entries.size } shouldContainExactly listOf(2, 1)
                compared.differences shouldBe setOf(Difference.VERDICT)
            }

            test("keeps the order in which the files first mention the vulnerabilities") {
                val files =
                    listOf(
                        file("3.x", vulnerability(cve3), vulnerability(cve1)),
                        file("4.x", vulnerability(cve2), vulnerability(cve1)),
                    )

                val compared = compareVulnerabilities(files)

                compared.map { it.primaryId } shouldContainExactly listOf(cve3, cve1, cve2)
            }
        }

        context("selection") {

            test("a tag in one file selects the entries of all files") {
                val tagged = file("3.x", vulnerability(cve1, tags = listOf(tag("web"))), vulnerability(cve2))
                val untagged = file("4.x", vulnerability(cve1), vulnerability(cve2))

                val compared = compareVulnerabilities(listOf(tagged, untagged), tags = setOf(tag("web")))

                compared.map { it.primaryId } shouldContainExactly listOf(cve1)
                compared.single().differences.shouldBeEmpty()
            }

            test("an ID selects the entries of all files, also those that only know the alias") {
                val byCve = file("3.x", vulnerability(cve1, aliases = listOf(ghsa1)), vulnerability(cve2))
                val byGhsa = file("4.x", vulnerability(ghsa1), vulnerability(cve2))

                val compared =
                    compareVulnerabilities(listOf(byCve, byGhsa), vulnIds = setOf(cve("cve-2026-0001")))

                compared.map { it.primaryId } shouldContainExactly listOf(cve1)
                compared.single().differences.shouldBeEmpty()
            }

            test("a tag and an ID together select only what matches both") {
                val web = listOf(tag("web"))
                val files = listOf(file("3.x", vulnerability(cve1, tags = web), vulnerability(cve2, tags = web)))

                val both = compareVulnerabilities(files, tags = web.toSet(), vulnIds = setOf(cve2))
                val none = compareVulnerabilities(files, tags = setOf(tag("cli")), vulnIds = setOf(cve2))

                both.map { it.primaryId } shouldContainExactly listOf(cve2)
                none.shouldBeEmpty()
            }
        }

        test("the summary counts all vulnerabilities and those that differ") {
            val files =
                listOf(file("3.x", vulnerability(cve1), vulnerability(cve2)), file("4.x", vulnerability(cve1)))

            val summary = summarizeComparison(compareVulnerabilities(files))

            summary shouldBe CompareSummary(compared = 2, differing = 1)
        }
    })
