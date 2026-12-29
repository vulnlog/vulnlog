// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.core.ParameterHolder
import com.github.ajalt.clikt.parameters.groups.OptionGroup
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.unique
import dev.vulnlog.lib.core.dispositionTokens
import dev.vulnlog.lib.core.verdictKindTokens
import dev.vulnlog.lib.core.workStateTokens

class ImpactFilterOptions : OptionGroup() {
    val statesRequest: Set<String> by option(
        "--state",
        metavar = "<state>",
        help =
            """
            Filter on vulnerability state. Use multiple times to filter on multiple states.
            Supported states: ${workStateTokens()}
            """.trimIndent(),
    ).multiple()
        .unique()

    val verdictsRequest: Set<String> by option(
        "--verdict",
        metavar = "<verdict>",
        help =
            """
            Filter on triage verdict. Use multiple times to filter on multiple verdicts.
            Supported verdicts: ${verdictKindTokens()}
            """.trimIndent(),
    ).multiple()
        .unique()

    val dispositionsRequest: Set<String> by option(
        "--disposition",
        metavar = "<disposition>",
        help =
            """
            Filter on the remediation intent of affected entries.
            Entries with no stated intent are not selected.
            Supported dispositions: ${dispositionTokens()}
            """.trimIndent(),
    ).multiple()
        .unique()

    val vulnIdsRequest: Set<String> by vulnIdFilterOption()

    val ecosystemsRequest: Set<String> by option(
        "--ecosystem",
        metavar = "<ecosystem>",
        help =
            """
            Filter on the ecosystem of an affected package, the PURL type such as maven, npm or deb.
            Entries without packages are not selected.
            Use multiple times to filter on multiple ecosystems.
            """.trimIndent(),
    ).multiple()
        .unique()
}

fun ParameterHolder.vulnIdFilterOption() =
    option(
        "--vuln-id",
        metavar = "<vuln-id>",
        help =
            """
            Filter on vulnerability ID, matching the ID or an alias of an entry.
            Use multiple times to filter on multiple IDs.
            """.trimIndent(),
    ).multiple()
        .unique()
