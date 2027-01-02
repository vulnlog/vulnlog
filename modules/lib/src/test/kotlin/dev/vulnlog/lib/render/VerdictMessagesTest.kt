// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.NewEntryOutcome
import dev.vulnlog.lib.core.verdict.VerdictField
import dev.vulnlog.lib.core.verdict.VerdictProblem
import dev.vulnlog.lib.model.VerdictKind
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly

class VerdictMessagesTest :
    FunSpec({

        test("names the option a verdict needs and its values") {
            val problems =
                listOf(
                    VerdictProblem.MissingField(VerdictField.SEVERITY, VerdictKind.AFFECTED),
                    VerdictProblem.MissingField(VerdictField.JUSTIFICATION, VerdictKind.NOT_AFFECTED),
                )

            val failures = renderNewEntryFailure(NewEntryOutcome.Rejected(problems))

            failures shouldContainExactly
                listOf(
                    Failure("verdict 'affected' needs --severity", "pass one of: low, medium, high, critical"),
                    Failure(
                        "verdict 'not affected' needs --justification",
                        "pass one of: component not present, inline mitigations already exist, " +
                            "vulnerable code cannot be controlled by adversary, " +
                            "vulnerable code not in execute path, vulnerable code not present",
                    ),
                )
        }

        test("names the option that does not fit and the verdict it belongs to") {
            val problems =
                listOf(
                    VerdictProblem.UnfitField(VerdictField.JUSTIFICATION, VerdictKind.AFFECTED),
                    VerdictProblem.UnfitField(VerdictField.DISPOSITION, VerdictKind.UNDER_INVESTIGATION),
                )

            val failures = renderNewEntryFailure(NewEntryOutcome.Rejected(problems))

            failures shouldContainExactly
                listOf(
                    Failure(
                        "--justification does not fit verdict 'affected'",
                        "leave it out, or pass --verdict \"not affected\"",
                    ),
                    Failure(
                        "--disposition does not fit an entry without a verdict",
                        "leave it out, or pass --verdict affected",
                    ),
                )
        }
    })
