// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.model.Project
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private fun request(
    targetExists: Boolean = false,
    force: Boolean = false,
) = InitRequest("acme", "widget", "alice", targetExists, force)

class InitDocumentTest :
    FunSpec({

        test("creates a file holding only the project, with the schema header") {
            val outcome = initDocument(request())

            outcome.shouldBeInstanceOf<InitOutcome.Created>().content shouldBe
                """
                |# ${'$'}schema: https://vulnlog.dev/schema/vulnlog-v1.json
                |---
                |schemaVersion: "1"
                |
                |project:
                |  organization: acme
                |  name: widget
                |  author: alice
                |
                |releases: []
                |
                |vulnerabilities: []
                |
                """.trimMargin()
        }

        test("fills in and lists a placeholder for each project value left out") {
            val none = InitRequest(null, null, null, targetExists = false, force = false)
            val nameOnly = none.copy(name = "widget")

            val outcomes = listOf(none, nameOnly).map { initDocument(it).shouldBeInstanceOf<InitOutcome.Created>() }

            outcomes.map { it.vulnlogFile.project } shouldBe
                listOf(
                    Project("My Organisation", "My Project", "My Team"),
                    Project("My Organisation", "widget", "My Team"),
                )
            outcomes.map { it.placeholderFields } shouldBe
                listOf(listOf("organization", "name", "author"), listOf("organization", "author"))
        }

        test("the created file passes validation without a finding") {
            val created = initDocument(request()).shouldBeInstanceOf<InitOutcome.Created>()

            val outcome = validateDocument(InputDocument(created.content, "vulnlog.yaml"))

            outcome.shouldBeInstanceOf<ValidationOutcome.Ok<*>>().findings.shouldBeEmpty()
        }

        test("refuses an existing target unless forced") {
            val requests = listOf(request(targetExists = true), request(targetExists = true, force = true))

            val outcomes = requests.map(::initDocument)

            outcomes.first() shouldBe InitOutcome.AlreadyExists
            outcomes.last().shouldBeInstanceOf<InitOutcome.Created>()
        }
    })
