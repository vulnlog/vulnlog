// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.core.findWorkState
import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.document.validated
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.reporting.WorkState
import dev.vulnlog.lib.model.vex.openvex.OpenVexDocumentId
import dev.vulnlog.lib.model.vex.openvex.OpenVexTooling
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.time.Instant

private fun request(
    targetExists: Boolean = false,
    force: Boolean = false,
    template: InitTemplate = InitTemplate.MINIMAL,
) = InitRequest("acme", "widget", "alice", targetExists, force, template)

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
            val none = InitRequest(null, null, null, targetExists = false, force = false, InitTemplate.MINIMAL)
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

        test("the demo template is Acme Shop with an entry under investigation, one not affected and one fixed") {
            val demo = InitRequest(null, null, null, targetExists = false, force = false, InitTemplate.DEMO)

            val created = initDocument(demo).shouldBeInstanceOf<InitOutcome.Created>()

            created.vulnlogFile.project shouldBe Project("Acme Corp", "Acme Shop", "Acme Product Security Team")
            created.vulnlogFile.vulnerabilities.map(::findWorkState) shouldBe
                listOf(WorkState.UNDER_INVESTIGATION, WorkState.NOT_APPLICABLE, WorkState.RESOLVED)
            created.placeholderFields.shouldBeEmpty()
        }

        test("the demo file gives an OpenVEX document") {
            val created =
                initDocument(request(template = InitTemplate.DEMO)).shouldBeInstanceOf<InitOutcome.Created>()
            val request =
                OpenVexRequest(
                    release = null,
                    tags = emptySet(),
                    baseline = null,
                    documentId = OpenVexDocumentId("https://vulnlog.dev/vex/demo"),
                    timestamp = Instant.parse("2026-07-15T00:00:00Z"),
                    tooling = OpenVexTooling("CLI", "0.21.0"),
                )

            val outcome = generateOpenVex(validated(created.content), request)

            outcome.shouldBeInstanceOf<OpenVexOutcome.Generated>()
        }

        test("the file of every template passes validation without a finding") {
            val contents =
                InitTemplate.entries.map { template ->
                    initDocument(request(template = template)).shouldBeInstanceOf<InitOutcome.Created>().content
                }

            val outcomes = contents.map { validateDocument(InputDocument(it, "vulnlog.yaml")) }

            outcomes.forEach { it.shouldBeInstanceOf<ValidationOutcome.Ok<*>>().findings.shouldBeEmpty() }
        }

        test("refuses an existing target unless forced") {
            val requests = listOf(request(targetExists = true), request(targetExists = true, force = true))

            val outcomes = requests.map(::initDocument)

            outcomes.first() shouldBe InitOutcome.AlreadyExists
            outcomes.last().shouldBeInstanceOf<InitOutcome.Created>()
        }
    })
