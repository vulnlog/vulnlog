// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.AddOutcome
import dev.vulnlog.lib.app.AddProblem

/** Before the write; [renderAddStatus] follows it. */
fun renderAddMessages(outcome: AddOutcome.Written): List<Message> =
    listOfNotNull(
        renderCommentsDropped(outcome.document.source).takeIf { outcome.commentsDropped },
        renderRemovedFields(outcome).takeIf { outcome.removedFields.isNotEmpty() },
    )

private fun renderRemovedFields(outcome: AddOutcome.Written): Message {
    val fields = outcome.removedFields.joinToString(", ", transform = ::nameOf)
    return Message.Verbose(
        "removed $fields from ${outcome.vulnId.id} in ${outcome.document.source}: left over from the old verdict",
    )
}

fun renderAddStatus(outcome: AddOutcome.Written): Message {
    val id = outcome.vulnId.id
    val target = outcome.document.source
    return when (outcome) {
        is AddOutcome.Added -> Message.Status(formatStatus(StatusVerb.ADDED, "$id to $target"))
        is AddOutcome.Updated -> Message.Status(formatStatus(StatusVerb.UPDATED, "$id in $target"))
    }
}

fun renderAddFailure(failed: AddOutcome.Failed): List<Failure> =
    when (failed) {
        is AddOutcome.Rejected -> failed.problems.map { problem -> renderAddProblem(failed.document.source, problem) }
    }

private fun renderAddProblem(
    target: String,
    problem: AddProblem,
): Failure =
    when (problem) {
        is AddProblem.UnknownReleases ->
            Failure(
                "$target: releases not defined in the file: ${problem.releases.joinToString(", ") { it.value }}",
                "declare them under 'releases' in the file first",
            )

        is AddProblem.UnknownTags ->
            Failure(
                "$target: tags not defined in the file: ${problem.tags.joinToString(", ") { it.value }}",
                "declare them under 'tags' in the file first",
            )

        is AddProblem.VulnIdIsAlias ->
            Failure(
                "$target: ${problem.id.id} is an alias of ${problem.entry.id}",
                "pass --vuln-id ${problem.entry.id} to update that entry",
            )

        is AddProblem.AliasInUse -> {
            val isEntryId = problem.alias == problem.entry
            val use = if (isEntryId) "the ID of another entry" else "an alias of ${problem.entry.id}"
            Failure(
                "$target: --alias ${problem.alias.id} is $use",
                "leave it out, or pass --vuln-id ${problem.entry.id} to update that entry",
            )
        }

        AddProblem.ReportWithoutSource ->
            Failure(
                "$target: a report by 'other' needs a source, which has no option",
                "leave out --reporter other, and add the report with its 'source' in the file",
            )

        is AddProblem.InvalidVerdict ->
            renderVerdictProblem(problem.problem).let { failure ->
                failure.copy(message = "$target: ${failure.message}")
            }

        is AddProblem.InvalidResult -> renderEditError(target, problem.error)
    }
