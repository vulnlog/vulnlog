// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.NewEntryOutcome
import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.dispositionTokens
import dev.vulnlog.lib.core.justificationTokens
import dev.vulnlog.lib.core.severityTokens
import dev.vulnlog.lib.core.verdict.VerdictField
import dev.vulnlog.lib.core.verdict.VerdictProblem
import dev.vulnlog.lib.model.VerdictKind

fun renderNewEntryFailure(failed: NewEntryOutcome.Failed): List<Failure> =
    when (failed) {
        is NewEntryOutcome.Rejected -> failed.problems.map(::renderVerdictProblem)
    }

internal fun renderVerdictProblem(problem: VerdictProblem): Failure =
    when (problem) {
        is VerdictProblem.MissingField ->
            Failure(
                "verdict '${problem.verdict.canonical()}' needs --${nameOf(problem.field)}",
                "pass one of: ${tokensOf(problem.field)}",
            )

        is VerdictProblem.UnfitField ->
            Failure(
                "--${nameOf(problem.field)} does not fit ${describe(problem.verdict)}",
                "leave it out, or pass --verdict ${verdictFor(problem.field)}",
            )
    }

/** The name of the field in the file, which the option repeats. */
internal fun nameOf(field: VerdictField): String =
    when (field) {
        VerdictField.SEVERITY -> "severity"
        VerdictField.DISPOSITION -> "disposition"
        VerdictField.JUSTIFICATION -> "justification"
    }

private fun describe(verdict: VerdictKind): String =
    when (verdict) {
        VerdictKind.UNDER_INVESTIGATION -> "an entry without a verdict"
        VerdictKind.AFFECTED, VerdictKind.NOT_AFFECTED -> "verdict '${verdict.canonical()}'"
    }

private fun tokensOf(field: VerdictField): String =
    when (field) {
        VerdictField.SEVERITY -> severityTokens()
        VerdictField.DISPOSITION -> dispositionTokens()
        VerdictField.JUSTIFICATION -> justificationTokens()
    }

private fun verdictFor(field: VerdictField): String =
    when (field) {
        VerdictField.SEVERITY, VerdictField.DISPOSITION -> "affected"
        VerdictField.JUSTIFICATION -> "\"not affected\""
    }
