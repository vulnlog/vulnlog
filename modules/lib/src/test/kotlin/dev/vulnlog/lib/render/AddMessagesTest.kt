// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.AddOutcome
import dev.vulnlog.lib.app.AddProblem
import dev.vulnlog.lib.app.EditError
import dev.vulnlog.lib.core.verdict.VerdictField
import dev.vulnlog.lib.core.verdict.VerdictProblem
import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VerdictKind
import dev.vulnlog.lib.model.VulnId
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe

private val DOCUMENT = InputDocument("---\n", "x.vl.yaml")
private val ID = VulnId.Cve("CVE-2026-1234")

class AddMessagesTest :
    FunSpec({

        test("renderAddStatus names the vulnerability and whether it was added or updated") {
            val outcomes =
                listOf(AddOutcome.Added(DOCUMENT, ID, "", false), AddOutcome.Updated(DOCUMENT, ID, "", false))

            val messages = outcomes.map(::renderAddStatus)

            messages shouldContainExactly
                listOf(
                    Message.Status("Added: CVE-2026-1234 to x.vl.yaml"),
                    Message.Status("Updated: CVE-2026-1234 in x.vl.yaml"),
                )
        }

        test("renderAddMessages warns only when the rewrite drops comments") {
            val outcomes =
                listOf(AddOutcome.Added(DOCUMENT, ID, "", true), AddOutcome.Updated(DOCUMENT, ID, "", false))

            val messages = outcomes.map(::renderAddMessages)

            messages.first() shouldContainExactly listOf(renderCommentsDropped("x.vl.yaml"))
            messages.last().shouldBeEmpty()
        }

        test("renderAddMessages tells verbosely which fields of the old verdict are gone") {
            val removed = setOf(VerdictField.SEVERITY, VerdictField.DISPOSITION)
            val outcome = AddOutcome.Updated(DOCUMENT, ID, "", false, removed)

            val messages = renderAddMessages(outcome)

            messages shouldContainExactly
                listOf(
                    Message.Verbose(
                        "removed severity, disposition from CVE-2026-1234 in x.vl.yaml: left over from the old verdict",
                    ),
                )
        }

        test("renderAddFailure names the file with a verdict problem") {
            val problem = VerdictProblem.MissingField(VerdictField.SEVERITY, VerdictKind.AFFECTED)
            val failed = AddOutcome.Rejected(DOCUMENT, listOf(AddProblem.InvalidVerdict(problem)))

            val failures = renderAddFailure(failed)

            failures.map { it.message } shouldContainExactly listOf("x.vl.yaml: verdict 'affected' needs --severity")
        }

        test("renderAddFailure points at the entry that already has the ID, and at the file for a source") {
            val ghsa = VulnId.Ghsa("GHSA-1111-2222-3333")
            val problems =
                listOf(
                    AddProblem.VulnIdIsAlias(ghsa, ID),
                    AddProblem.AliasInUse(ghsa, ID),
                    AddProblem.AliasInUse(ID, ID),
                    AddProblem.ReportWithoutSource,
                )

            val failures = renderAddFailure(AddOutcome.Rejected(DOCUMENT, problems))

            failures shouldContainExactly
                listOf(
                    Failure(
                        "x.vl.yaml: GHSA-1111-2222-3333 is an alias of CVE-2026-1234",
                        "pass --vuln-id CVE-2026-1234 to update that entry",
                    ),
                    Failure(
                        "x.vl.yaml: --alias GHSA-1111-2222-3333 is an alias of CVE-2026-1234",
                        "leave it out, or pass --vuln-id CVE-2026-1234 to update that entry",
                    ),
                    Failure(
                        "x.vl.yaml: --alias CVE-2026-1234 is the ID of another entry",
                        "leave it out, or pass --vuln-id CVE-2026-1234 to update that entry",
                    ),
                    Failure(
                        "x.vl.yaml: a report by 'other' needs a source, which has no option",
                        "leave out --reporter other, and add the report with its 'source' in the file",
                    ),
                )
        }

        test("renderAddFailure names the place of an error in the result, when it has one") {
            val errors = listOf(EditError("vulnerabilities[X].id", "Invalid ID."), EditError(null, "Invalid YAML"))

            val failures = renderAddFailure(AddOutcome.Rejected(DOCUMENT, errors.map(AddProblem::InvalidResult)))

            val hint = "no file was changed, correct this and run the command again"
            failures shouldContainExactly
                listOf(
                    Failure("x.vl.yaml: vulnerabilities[X].id: Invalid ID", hint),
                    Failure("x.vl.yaml: Invalid YAML", hint),
                )
        }

        test("renderAddFailure names the unknown releases and tags, each with what to do") {
            val undefinedReleases = AddProblem.UnknownReleases(listOf(Release("9.9.9")))
            val undefinedTags = AddProblem.UnknownTags(listOf(Tag("a"), Tag("b")))
            val failed = AddOutcome.Rejected(DOCUMENT, listOf(undefinedReleases, undefinedTags))

            val failures = renderAddFailure(failed)

            failures shouldBe
                listOf(
                    Failure(
                        "x.vl.yaml: releases not defined in the file: 9.9.9",
                        "declare them under 'releases' in the file first",
                    ),
                    Failure(
                        "x.vl.yaml: tags not defined in the file: a, b",
                        "declare them under 'tags' in the file first",
                    ),
                )
        }
    })
