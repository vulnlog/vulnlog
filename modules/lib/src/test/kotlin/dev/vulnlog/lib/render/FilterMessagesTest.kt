// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.core.filter.FilterProblem
import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.fixtures.release
import dev.vulnlog.lib.fixtures.tag
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.VerdictKind
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith

private val threeReleases = listOf(release("1.0.0"), release("2.0.0"), release("3.0.0"))

class FilterMessagesTest :
    FunSpec({

        test("words every release problem, in order, with the releases to choose from") {
            val problems =
                listOf(
                    FilterProblem.UnknownRelease(release("9.9.9"), threeReleases),
                    FilterProblem.BlankRelease(threeReleases),
                )

            val failures = renderFilterProblems(problems)

            failures shouldContainExactly
                listOf(
                    Failure("Release not found: 9.9.9", "Known releases: 1.0.0, 2.0.0, 3.0.0"),
                    Failure("Release must not be blank", "Known releases: 1.0.0, 2.0.0, 3.0.0"),
                )
        }

        test("names the known tags, or says plainly that the input declares none") {
            val problems =
                listOf(
                    FilterProblem.UnknownTags(listOf(tag("aaa"), tag("zzz")), listOf(tag("internal"))),
                    FilterProblem.BlankTag(emptyList()),
                )

            val failures = renderFilterProblems(problems)

            failures shouldContainExactly
                listOf(
                    Failure("Tag not found: aaa, zzz", "Known tags: internal"),
                    Failure("Tag must not be blank", "The input declares no tags."),
                )
        }

        test("names an unknown reporter and the supported ones") {
            val problems = listOf(FilterProblem.UnknownReporter("bogus"))

            val failure = renderFilterProblems(problems).single()

            failure.message shouldBe "Invalid reporter: bogus"
            failure.hint shouldStartWith "Supported reporters: dependency-check, github-dependabot"
        }

        test("names every unknown state, verdict and disposition and the supported ones") {
            val problems =
                listOf(
                    FilterProblem.UnknownStates(listOf("andere", "bogus")),
                    FilterProblem.UnknownVerdicts(listOf("bogus")),
                    FilterProblem.UnknownDispositions(listOf("bogus")),
                )

            val failures = renderFilterProblems(problems)

            failures shouldContainExactly
                listOf(
                    Failure(
                        "Invalid state: andere, bogus",
                        "Supported states: under investigation, open, accepted, resolved, not applicable",
                    ),
                    Failure(
                        "Invalid verdict: bogus",
                        "Supported verdicts: under investigation, affected, not affected",
                    ),
                    Failure("Invalid disposition: bogus", "Supported dispositions: will fix, wont fix"),
                )
        }

        test("names every unknown ID, and how to pass one when it is blank") {
            val problems =
                listOf(
                    FilterProblem.UnknownVulnIds(listOf("CVE-2099-0001", "CVE-2099-0002")),
                    FilterProblem.BlankVulnId,
                )

            val failures = renderFilterProblems(problems)

            failures shouldBe
                listOf(
                    Failure(
                        "Vulnerability ID not found: CVE-2099-0001, CVE-2099-0002",
                        "No entry in the input has this ID or alias",
                    ),
                    Failure(
                        "Vulnerability ID must not be blank",
                        "Pass the ID or an alias of an entry, for example CVE-2021-44228",
                    ),
                )
        }

        test("names every unknown ecosystem with the ecosystems of the input, and says when there are none") {
            val problems =
                listOf(
                    FilterProblem.UnknownEcosystems(
                        listOf(Ecosystem("mvn"), Ecosystem("pypi")),
                        listOf(Ecosystem("apk"), Ecosystem("maven")),
                    ),
                    FilterProblem.BlankEcosystem(emptyList()),
                )

            val failures = renderFilterProblems(problems)

            failures shouldBe
                listOf(
                    Failure("Ecosystem not found: mvn, pypi", "Ecosystems in the input: apk, maven"),
                    Failure("Ecosystem must not be blank", "No entry in the input names a package."),
                )
        }

        test("reports one verbose message per active filter dimension, under its canonical tokens") {
            val filter =
                ResolvedFilter(
                    reporter = ReporterType.CARGO_AUDIT,
                    releases = setOf(release("1.0.0"), release("2.0.0")),
                    tags = setOf(tag("internal")),
                    states = setOf(WorkState.NOT_APPLICABLE),
                    verdicts = setOf(VerdictKind.NOT_AFFECTED),
                    dispositions = setOf(Disposition.WONT_FIX),
                    fixedIn = release("2.0.0"),
                    vulnIds = setOf(VulnId.Ghsa("GHSA-jfh8-c2jp-5v3q"), VulnId.Cve("CVE-2021-44228")),
                    ecosystems = setOf(Ecosystem("npm"), Ecosystem("maven")),
                )

            val messages = renderFilterResolution(filter)

            messages shouldContainExactly
                listOf(
                    "as-of filter expanded to releases: 1.0.0, 2.0.0",
                    "tag filter matched tags: internal",
                    "reporter filter: cargo-audit",
                    "state filter: not applicable",
                    "verdict filter: not affected",
                    "disposition filter: wont fix",
                    "fixed-in filter: 2.0.0",
                    "vuln-id filter: CVE-2021-44228, GHSA-jfh8-c2jp-5v3q",
                    "ecosystem filter: maven, npm",
                ).map(Message::Verbose)
        }

        test("reports nothing for an inactive filter") {
            val messages = renderFilterResolution(ResolvedFilter())

            messages.shouldBeEmpty()
        }
    })
