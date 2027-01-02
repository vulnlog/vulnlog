// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import dev.vulnlog.lib.app.AddOutcome
import dev.vulnlog.lib.app.CopyOutcome
import dev.vulnlog.lib.app.FilterRejected
import dev.vulnlog.lib.app.InitOutcome
import dev.vulnlog.lib.app.NewEntryOutcome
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

/** Mirrors [Outcomes] for the CLI */
fun exitCode(failed: OpenVexOutcome.Failed): ExitCode =
    when (failed) {
        is FilterRejected -> ExitCode.INVALID_FLAG_VALUE
        is OpenVexOutcome.BaselineRejected -> ExitCode.INVALID_FLAG_VALUE
        is OpenVexOutcome.NoStatementApplies -> ExitCode.VALIDATION_ERROR
    }

fun exitCode(failed: SuppressionOutcome.Failed): ExitCode =
    when (failed) {
        is FilterRejected -> ExitCode.INVALID_FLAG_VALUE
        is SuppressionOutcome.SeveralReporters -> ExitCode.GENERAL_ERROR
        is SuppressionOutcome.Unencodable -> ExitCode.VALIDATION_ERROR
    }

fun exitCode(failed: ImpactReportOutcome.Failed): ExitCode =
    when (failed) {
        is ImpactReportProjectsDiffer -> ExitCode.VALIDATION_ERROR
        is ImpactReportFilterRejected -> ExitCode.INVALID_FLAG_VALUE
    }

fun exitCode(failed: ChangelogOutcome.Failed): ExitCode =
    when (failed) {
        is ChangelogProjectsDiffer -> ExitCode.VALIDATION_ERROR
        is ChangelogFilterRejected -> ExitCode.INVALID_FLAG_VALUE
    }

fun exitCode(failed: CompareReportOutcome.Failed): ExitCode =
    when (failed) {
        is CompareReportProjectsDiffer -> ExitCode.VALIDATION_ERROR
        is CompareReportFilterRejected -> ExitCode.INVALID_FLAG_VALUE
    }

fun exitCode(failed: AddOutcome.Failed): ExitCode =
    when (failed) {
        is AddOutcome.Rejected -> ExitCode.GENERAL_ERROR
    }

fun exitCode(failed: NewEntryOutcome.Failed): ExitCode =
    when (failed) {
        is NewEntryOutcome.Rejected -> ExitCode.GENERAL_ERROR
    }

fun exitCode(failed: CopyOutcome.Failed): ExitCode =
    when (failed) {
        is CopyOutcome.IdsNotInSource, is CopyOutcome.DestinationsRejected -> ExitCode.GENERAL_ERROR
    }

fun exitCode(failed: InitOutcome.Failed): ExitCode =
    when (failed) {
        InitOutcome.AlreadyExists -> ExitCode.GENERAL_ERROR
    }

fun exitCode(unavailable: OpenVexBaselineRead.Unavailable): ExitCode =
    when (unavailable) {
        OpenVexBaselineRead.Absent -> ExitCode.INVALID_FLAG_VALUE
        is OpenVexBaselineRead.Unreadable -> ExitCode.GENERAL_ERROR
    }

fun exitCode(failed: InputRead.Failed): ExitCode =
    when (failed) {
        is InputRead.Missing, is InputRead.Denied, is InputRead.Unreadable -> ExitCode.GENERAL_ERROR
    }

fun exitCode(failed: OutputWrite.Failed): ExitCode =
    when (failed) {
        is OutputWrite.MissingDirectory, is OutputWrite.Denied, is OutputWrite.Unwritable -> ExitCode.GENERAL_ERROR
    }
