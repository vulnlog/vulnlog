// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.gradle.internal

import dev.vulnlog.lib.app.CopyOutcome
import dev.vulnlog.lib.app.FilterRejected
import dev.vulnlog.lib.app.FormatOutcome
import dev.vulnlog.lib.app.InitOutcome
import dev.vulnlog.lib.app.OpenVexOutcome
import dev.vulnlog.lib.app.SuppressionOutcome
import dev.vulnlog.lib.app.report.ChangelogFilterRejected
import dev.vulnlog.lib.app.report.ChangelogOutcome
import dev.vulnlog.lib.app.report.ChangelogProjectsDiffer
import dev.vulnlog.lib.app.report.CompareReportFilterRejected
import dev.vulnlog.lib.app.report.CompareReportOutcome
import dev.vulnlog.lib.app.report.CompareReportProjectsDiffer
import dev.vulnlog.lib.app.report.ImpactReportFilterRejected
import dev.vulnlog.lib.app.report.ImpactReportOutcome
import dev.vulnlog.lib.app.report.ImpactReportProjectsDiffer
import dev.vulnlog.lib.document.InputRead
import dev.vulnlog.lib.model.OutputWrite
import dev.vulnlog.lib.model.vex.openvex.OpenVexBaselineRead
import dev.vulnlog.lib.render.formatFailureMessage
import dev.vulnlog.lib.render.renderCopyFailure
import dev.vulnlog.lib.render.renderFilterProblems
import dev.vulnlog.lib.render.renderInitFailure
import dev.vulnlog.lib.render.renderInputFailure
import dev.vulnlog.lib.render.renderNotFormatted
import dev.vulnlog.lib.render.renderOpenVexBaselineFailure
import dev.vulnlog.lib.render.renderOpenVexFailure
import dev.vulnlog.lib.render.renderProjectsDiffer
import dev.vulnlog.lib.render.renderSuppressionEncodingProblems
import dev.vulnlog.lib.render.renderWriteFailure
import org.gradle.api.GradleException
import org.gradle.api.InvalidUserDataException
import org.gradle.api.tasks.VerificationException

private const val BASELINE_OPTION = "'baseline'"
private const val RELEASE_OPTION = "'release'"

/** Mirrors `exitCode` in the CLI's `Exits.kt` for the Gradle plugin. */
fun failure(
    failed: OpenVexOutcome.Failed,
    baseline: String,
): GradleException {
    val message = formatFailureMessage(renderOpenVexFailure(failed, baseline, BASELINE_OPTION, RELEASE_OPTION))
    return when (failed) {
        is FilterRejected -> InvalidUserDataException(message)
        is OpenVexOutcome.BaselineRejected -> InvalidUserDataException(message)
        is OpenVexOutcome.NoStatementApplies -> VerificationException(message)
    }
}

/** Representation errors are invalid input; existing filter failures keep their plain wrapper. */
fun failure(failed: SuppressionOutcome.Failed): GradleException =
    when (failed) {
        is FilterRejected -> GradleException(formatFailureMessage(renderFilterProblems(failed.problems)))

        is SuppressionOutcome.Unencodable ->
            InvalidUserDataException(formatFailureMessage(renderSuppressionEncodingProblems(failed.problems)))

        // The task writes one file per reporter, so it never asks for a single file.
        is SuppressionOutcome.SeveralReporters -> error("vulnlogSuppress never targets a single file")
    }

fun failure(failed: ImpactReportOutcome.Failed): GradleException =
    when (failed) {
        is ImpactReportProjectsDiffer -> GradleException(formatFailureMessage(listOf(renderProjectsDiffer(failed))))
        is ImpactReportFilterRejected -> GradleException(formatFailureMessage(renderFilterProblems(failed.problems)))
    }

fun failure(failed: ChangelogOutcome.Failed): GradleException =
    when (failed) {
        is ChangelogProjectsDiffer -> GradleException(formatFailureMessage(listOf(renderProjectsDiffer(failed))))
        is ChangelogFilterRejected -> GradleException(formatFailureMessage(renderFilterProblems(failed.problems)))
    }

fun failure(failed: CompareReportOutcome.Failed): GradleException =
    when (failed) {
        is CompareReportProjectsDiffer -> GradleException(formatFailureMessage(listOf(renderProjectsDiffer(failed))))
        is CompareReportFilterRejected -> GradleException(formatFailureMessage(renderFilterProblems(failed.problems)))
    }

fun failure(notCanonical: List<FormatOutcome.NotCanonical>): GradleException {
    val failed = renderNotFormatted(notCanonical.map { it.document.source }, "run the vulnlogFormat task to fix them")
    return GradleException(formatFailureMessage(listOf(failed)))
}

fun failure(failed: CopyOutcome.Failed): GradleException {
    val message = formatFailureMessage(renderCopyFailure(failed))
    return when (failed) {
        is CopyOutcome.IdsNotInSource, is CopyOutcome.DestinationsRejected -> GradleException(message)
    }
}

fun failure(
    failed: InitOutcome.Failed,
    target: String,
): GradleException {
    val message = formatFailureMessage(listOf(renderInitFailure(failed, target, "--force")))
    return when (failed) {
        InitOutcome.AlreadyExists -> GradleException(message)
    }
}

fun failure(
    unreadable: OpenVexBaselineRead.Unreadable,
    baseline: String,
): GradleException =
    InvalidUserDataException(
        formatFailureMessage(listOf(renderOpenVexBaselineFailure(unreadable, baseline, BASELINE_OPTION))),
    )

fun failure(failed: InputRead.Failed): GradleException {
    val message = formatFailureMessage(listOf(renderInputFailure(failed)))
    return when (failed) {
        is InputRead.Missing, is InputRead.Denied, is InputRead.Unreadable -> InvalidUserDataException(message)
    }
}

fun failure(failed: OutputWrite.Failed): GradleException {
    val message = formatFailureMessage(listOf(renderWriteFailure(failed)))
    return when (failed) {
        is OutputWrite.MissingDirectory, is OutputWrite.Denied, is OutputWrite.Unwritable ->
            InvalidUserDataException(message)
    }
}
