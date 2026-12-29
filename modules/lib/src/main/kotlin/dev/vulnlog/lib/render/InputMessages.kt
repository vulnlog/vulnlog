// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.report.ChangelogProjectsDiffer
import dev.vulnlog.lib.app.report.CompareReportProjectsDiffer
import dev.vulnlog.lib.app.report.ImpactReportProjectsDiffer
import dev.vulnlog.lib.document.InputRead

fun renderInputFailure(failed: InputRead.Failed): Failure {
    val (reason, hint) =
        when (failed) {
            is InputRead.Missing -> "it does not exist" to "check the path"
            is InputRead.Denied -> "permission denied" to "make the file readable for this user"
            is InputRead.Unreadable -> failed.reason to "pass a readable Vulnlog file"
        }
    return Failure("cannot read ${failed.source}: $reason", hint)
}

fun renderProjectsDiffer(failed: ImpactReportProjectsDiffer): Failure = projectsDifferFailure(failed.projects.size)

fun renderProjectsDiffer(failed: ChangelogProjectsDiffer): Failure = projectsDifferFailure(failed.projects.size)

fun renderProjectsDiffer(failed: CompareReportProjectsDiffer): Failure = projectsDifferFailure(failed.projects.size)

private fun projectsDifferFailure(projectCount: Int): Failure =
    Failure(
        "all input files must share the same project metadata, found $projectCount different ones",
        "give every input the same project block, or report each project on its own",
    )
