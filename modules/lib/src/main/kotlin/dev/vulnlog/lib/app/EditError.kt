// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.finding.FindingSeverity

/** Why no command could read the edited file. It names no line, because the edited text is never written. */
data class EditError(
    val path: String?,
    val message: String,
)

/** The [document] passed validation before, so every error in its new [content] comes from the edit. */
internal fun findEditErrors(
    document: InputDocument,
    content: String,
): List<EditError> =
    when (val outcome = validateDocument(document.copy(content = content))) {
        is ValidationOutcome.Ok -> emptyList()

        is InputRejected.Unparsable -> outcome.problems.map { problem -> EditError(problem.path, problem.message) }

        is InputRejected.Invalid ->
            outcome.findings
                .filter { finding -> finding.severity == FindingSeverity.ERROR }
                .map { finding -> EditError(finding.path, finding.message) }
    }
