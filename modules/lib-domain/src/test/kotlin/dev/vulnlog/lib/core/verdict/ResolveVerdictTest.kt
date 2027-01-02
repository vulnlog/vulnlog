// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.verdict

import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VerdictKind
import dev.vulnlog.lib.model.VexJustification
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe

private val AFFECTED = Verdict.Affected(Severity.HIGH, Disposition.WILL_FIX)
private val NOT_AFFECTED = Verdict.NotAffected(VexJustification.VULNERABLE_CODE_NOT_PRESENT)

class ResolveVerdictTest :
    FunSpec({

        context("resolves") {

            test("a complete verdict, whatever the entry had before") {
                val request =
                    VerdictRequest(VerdictKind.AFFECTED, severity = Severity.HIGH, disposition = Disposition.WILL_FIX)

                val outcomes =
                    listOf(Verdict.UnderInvestigation, NOT_AFFECTED).map { current -> resolveVerdict(request, current) }

                outcomes shouldContainExactly List(2) { VerdictOutcome.Resolved(AFFECTED) }
            }

            test("a new verdict without the fields of the old one") {
                val request = VerdictRequest(VerdictKind.AFFECTED, severity = Severity.LOW)

                val outcome = resolveVerdict(request, NOT_AFFECTED)

                outcome shouldBe VerdictOutcome.Resolved(Verdict.Affected(Severity.LOW))
            }

            test("the change to not affected") {
                val request = VerdictRequest(VerdictKind.NOT_AFFECTED, justification = NOT_AFFECTED.justification)

                val outcome = resolveVerdict(request, AFFECTED)

                outcome shouldBe VerdictOutcome.Resolved(NOT_AFFECTED)
            }

            test("a single field, and keeps the rest of the verdict") {
                val request = VerdictRequest(severity = Severity.LOW)

                val outcome = resolveVerdict(request, AFFECTED)

                outcome shouldBe VerdictOutcome.Resolved(AFFECTED.copy(severity = Severity.LOW))
            }

            test("the same verdict again, or no request at all, to the current verdict") {
                val outcomes =
                    listOf(
                        resolveVerdict(VerdictRequest(VerdictKind.AFFECTED), AFFECTED),
                        resolveVerdict(VerdictRequest(VerdictKind.NOT_AFFECTED), NOT_AFFECTED),
                        resolveVerdict(VerdictRequest(), Verdict.UnderInvestigation),
                    )

                outcomes shouldContainExactly
                    listOf(AFFECTED, NOT_AFFECTED, Verdict.UnderInvestigation).map(VerdictOutcome::Resolved)
            }
        }

        context("rejects") {

            test("a verdict without the field it needs") {
                val outcomes =
                    listOf(
                        resolveVerdict(VerdictRequest(VerdictKind.AFFECTED), NOT_AFFECTED),
                        resolveVerdict(VerdictRequest(VerdictKind.NOT_AFFECTED), AFFECTED),
                    )

                outcomes shouldContainExactly
                    listOf(
                        VerdictProblem.MissingField(VerdictField.SEVERITY, VerdictKind.AFFECTED),
                        VerdictProblem.MissingField(VerdictField.JUSTIFICATION, VerdictKind.NOT_AFFECTED),
                    ).map { problem -> VerdictOutcome.Rejected(listOf(problem)) }
            }

            test("every field on an entry without a verdict") {
                val request =
                    VerdictRequest(
                        severity = Severity.LOW,
                        disposition = Disposition.WILL_FIX,
                        justification = NOT_AFFECTED.justification,
                    )

                val outcome = resolveVerdict(request, Verdict.UnderInvestigation)

                val problems =
                    VerdictField.entries.map { VerdictProblem.UnfitField(it, VerdictKind.UNDER_INVESTIGATION) }
                outcome shouldBe VerdictOutcome.Rejected(problems)
            }

            test("a field of the other verdict that the entry has") {
                val request = VerdictRequest(severity = Severity.LOW)

                val outcome = resolveVerdict(request, NOT_AFFECTED)

                val problem = VerdictProblem.UnfitField(VerdictField.SEVERITY, VerdictKind.NOT_AFFECTED)
                outcome shouldBe VerdictOutcome.Rejected(listOf(problem))
            }

            test("an unfit and a missing field at once") {
                val request = VerdictRequest(VerdictKind.AFFECTED, justification = NOT_AFFECTED.justification)

                val outcome = resolveVerdict(request, Verdict.UnderInvestigation)

                outcome shouldBe
                    VerdictOutcome.Rejected(
                        listOf(
                            VerdictProblem.UnfitField(VerdictField.JUSTIFICATION, VerdictKind.AFFECTED),
                            VerdictProblem.MissingField(VerdictField.SEVERITY, VerdictKind.AFFECTED),
                        ),
                    )
            }
        }

        test("findVerdictFields names only the fields with a value") {
            val verdicts = listOf(Verdict.UnderInvestigation, AFFECTED, AFFECTED.copy(disposition = null), NOT_AFFECTED)

            val fields = verdicts.map(::findVerdictFields)

            fields shouldContainExactly
                listOf(
                    emptySet(),
                    setOf(VerdictField.SEVERITY, VerdictField.DISPOSITION),
                    setOf(VerdictField.SEVERITY),
                    setOf(VerdictField.JUSTIFICATION),
                )
        }
    })
