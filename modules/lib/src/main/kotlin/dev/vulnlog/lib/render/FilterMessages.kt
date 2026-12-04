// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.dispositionTokens
import dev.vulnlog.lib.core.filter.FilterProblem
import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.verdictKindTokens
import dev.vulnlog.lib.core.workStateTokens
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Tag

fun renderFilterProblems(problems: List<FilterProblem>): List<Failure> =
    problems.map { problem -> Failure(message(problem), hint(problem)) }

fun renderFilterResolution(filter: ResolvedFilter): List<Message> =
    listOfNotNull(
        filter.releases
            .takeIf { it.isNotEmpty() }
            ?.let { releases -> "as-of filter expanded to releases: ${releases.joinToString(", ") { it.value }}" },
        filter.tags
            .takeIf { it.isNotEmpty() }
            ?.let { tags -> "tag filter matched tags: ${tags.joinToString(", ") { it.value }}" },
        filter.reporter?.let { reporter -> "reporter filter: ${reporter.canonical()}" },
        filter.states
            .takeIf { it.isNotEmpty() }
            ?.let { states -> "state filter: ${states.joinToString(", ") { it.canonical() }}" },
        filter.verdicts
            .takeIf { it.isNotEmpty() }
            ?.let { verdicts -> "verdict filter: ${verdicts.joinToString(", ") { it.canonical() }}" },
        filter.dispositions
            .takeIf { it.isNotEmpty() }
            ?.let { dispositions -> "disposition filter: ${dispositions.joinToString(", ") { canonical(it) }}" },
        filter.fixedIn?.let { release -> "fixed-in filter: ${release.value}" },
        filter.vulnIds
            .takeIf { it.isNotEmpty() }
            ?.let { vulnIds -> "vuln-id filter: ${vulnIds.map { it.id }.sorted().joinToString(", ")}" },
        filter.ecosystems
            .takeIf { it.isNotEmpty() }
            ?.let { ecosystems -> "ecosystem filter: ${ecosystems.map { it.value }.sorted().joinToString(", ")}" },
    ).map(Message::Verbose)

private fun message(problem: FilterProblem): String =
    when (problem) {
        is FilterProblem.BlankRelease -> "Release must not be blank"
        is FilterProblem.UnknownRelease -> "Release not found: ${problem.requested.value}"
        is FilterProblem.BlankTag -> "Tag must not be blank"
        is FilterProblem.UnknownTags -> "Tag not found: ${problem.requested.joinToString(", ") { it.value }}"
        is FilterProblem.UnknownReporter -> "Invalid reporter: ${problem.requested}"
        is FilterProblem.UnknownStates -> "Invalid state: ${problem.requested.joinToString(", ")}"
        is FilterProblem.UnknownVerdicts -> "Invalid verdict: ${problem.requested.joinToString(", ")}"
        is FilterProblem.UnknownDispositions -> "Invalid disposition: ${problem.requested.joinToString(", ")}"
        FilterProblem.BlankVulnId -> "Vulnerability ID must not be blank"
        is FilterProblem.UnknownVulnIds -> "Vulnerability ID not found: ${problem.requested.joinToString(", ")}"
        is FilterProblem.BlankEcosystem -> "Ecosystem must not be blank"
        is FilterProblem.UnknownEcosystems ->
            "Ecosystem not found: ${problem.requested.joinToString(", ") { it.value }}"
    }

private fun hint(problem: FilterProblem): String =
    when (problem) {
        is FilterProblem.BlankRelease -> knownReleases(problem.known)
        is FilterProblem.UnknownRelease -> knownReleases(problem.known)
        is FilterProblem.BlankTag -> knownTags(problem.known)
        is FilterProblem.UnknownTags -> knownTags(problem.known)
        is FilterProblem.UnknownReporter ->
            "Supported reporters: ${ReporterType.entries.joinToString(", ") { it.canonical() }}"

        is FilterProblem.UnknownStates -> "Supported states: ${workStateTokens()}"
        is FilterProblem.UnknownVerdicts -> "Supported verdicts: ${verdictKindTokens()}"
        is FilterProblem.UnknownDispositions -> "Supported dispositions: ${dispositionTokens()}"
        FilterProblem.BlankVulnId -> "Pass the ID or an alias of an entry, for example CVE-2021-44228"
        is FilterProblem.UnknownVulnIds -> "No entry in the input has this ID or alias"
        is FilterProblem.BlankEcosystem -> knownEcosystems(problem.known)
        is FilterProblem.UnknownEcosystems -> knownEcosystems(problem.known)
    }

private fun knownReleases(known: List<Release>): String = "Known releases: ${known.joinToString(", ") { it.value }}"

private fun knownTags(known: List<Tag>): String =
    if (known.isEmpty()) "The input declares no tags." else "Known tags: ${known.joinToString(", ") { it.value }}"

private fun knownEcosystems(known: List<Ecosystem>): String =
    if (known.isEmpty()) {
        "No entry in the input names a package."
    } else {
        "Ecosystems in the input: ${known.joinToString(", ") { it.value }}"
    }
