// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.verdict

import dev.vulnlog.lib.core.kind
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VerdictKind

/**
 * Applies the [request] to the [current] verdict. What the request leaves out comes from the current verdict, as long as
 * the verdict stays the same. Every field is checked before deciding, so a rejection names all problems at once.
 */
fun resolveVerdict(
    request: VerdictRequest,
    current: Verdict,
): VerdictOutcome {
    val kind = request.verdict ?: current.kind()
    val unfit = (requestedFields(request) - allowedFields(kind)).map { VerdictProblem.UnfitField(it, kind) }
    return when (kind) {
        VerdictKind.UNDER_INVESTIGATION -> outcomeOf(Verdict.UnderInvestigation, unfit)

        VerdictKind.AFFECTED -> {
            val affected = current as? Verdict.Affected
            val verdict =
                (request.severity ?: affected?.severity)
                    ?.let { severity -> Verdict.Affected(severity, request.disposition ?: affected?.disposition) }
            outcomeOf(verdict, unfit, VerdictProblem.MissingField(VerdictField.SEVERITY, kind))
        }

        VerdictKind.NOT_AFFECTED -> {
            val notAffected = current as? Verdict.NotAffected
            val verdict = (request.justification ?: notAffected?.justification)?.let(Verdict::NotAffected)
            outcomeOf(verdict, unfit, VerdictProblem.MissingField(VerdictField.JUSTIFICATION, kind))
        }
    }
}

/** The fields [verdict] has a value for. */
fun findVerdictFields(verdict: Verdict): Set<VerdictField> =
    when (verdict) {
        Verdict.UnderInvestigation -> emptySet()
        is Verdict.Affected ->
            setOfNotNull(VerdictField.SEVERITY, VerdictField.DISPOSITION.takeIf { verdict.disposition != null })
        is Verdict.NotAffected -> setOf(VerdictField.JUSTIFICATION)
    }

private fun outcomeOf(
    verdict: Verdict?,
    unfit: List<VerdictProblem>,
    missing: VerdictProblem? = null,
): VerdictOutcome =
    when {
        verdict == null -> VerdictOutcome.Rejected(unfit + listOfNotNull(missing))
        unfit.isNotEmpty() -> VerdictOutcome.Rejected(unfit)
        else -> VerdictOutcome.Resolved(verdict)
    }

private fun requestedFields(request: VerdictRequest): Set<VerdictField> =
    setOfNotNull(
        VerdictField.SEVERITY.takeIf { request.severity != null },
        VerdictField.DISPOSITION.takeIf { request.disposition != null },
        VerdictField.JUSTIFICATION.takeIf { request.justification != null },
    )

private fun allowedFields(kind: VerdictKind): Set<VerdictField> =
    when (kind) {
        VerdictKind.UNDER_INVESTIGATION -> emptySet()
        VerdictKind.AFFECTED -> setOf(VerdictField.SEVERITY, VerdictField.DISPOSITION)
        VerdictKind.NOT_AFFECTED -> setOf(VerdictField.JUSTIFICATION)
    }
