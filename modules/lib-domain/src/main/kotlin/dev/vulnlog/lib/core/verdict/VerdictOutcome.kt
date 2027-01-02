// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.verdict

import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VerdictKind

sealed interface VerdictOutcome {
    data class Resolved(
        val verdict: Verdict,
    ) : VerdictOutcome

    data class Rejected(
        val problems: List<VerdictProblem>,
    ) : VerdictOutcome
}

/** The fields of an entry that depend on its verdict. */
enum class VerdictField { SEVERITY, DISPOSITION, JUSTIFICATION }

sealed interface VerdictProblem {
    data class MissingField(
        val field: VerdictField,
        val verdict: VerdictKind,
    ) : VerdictProblem

    data class UnfitField(
        val field: VerdictField,
        val verdict: VerdictKind,
    ) : VerdictProblem
}
