// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.report

import dev.vulnlog.lib.fixtures.purl
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.reporting.Impact
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import java.time.Instant

class ReportFieldsTest :
    FunSpec({

        test("writes the generation time to the second, in UTC") {
            val generatedAt = Instant.parse("2026-11-22T14:32:05.476110281Z")

            val formatted = formatGeneratedAt(generatedAt)

            formatted shouldBe "2026-11-22T14:32:05Z"
        }

        test("labels the impact as the readable reports name it") {
            val impacts =
                listOf(
                    Impact.Affected(Severity.CRITICAL),
                    Impact.NotAffected(VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH),
                    Impact.Unknown,
                )

            val labels = impacts.map(::labelImpact)

            labels shouldContainExactly listOf("critical", "not affected", "not triaged")
        }

        test("labels the verdict, the severity and the justification with the tokens of the Vulnlog file") {
            val impacts =
                listOf(
                    Impact.Affected(Severity.CRITICAL),
                    Impact.NotAffected(VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH),
                    Impact.Unknown,
                )

            val labels = impacts.map { listOf(labelVerdict(it), labelSeverity(it), labelJustification(it)) }

            labels shouldContainExactly
                listOf(
                    listOf("affected", "critical", null),
                    listOf("not affected", null, "vulnerable code not in execute path"),
                    listOf(null, null, null),
                )
        }

        test("sorts packages by ecosystem, then by the name a reader sees") {
            val muslUtils = purl("pkg:apk/alpine/musl-utils@1.2.6-r2")
            val musl = purl("pkg:apk/alpine/musl@1.2.6-r2")
            val curl = purl("pkg:deb/debian/curl@7.50.3-1")
            val lodash = purl("pkg:npm/lodash@4.17.20")

            val sorted = sortPackages(setOf(lodash, curl, muslUtils, musl))

            sorted shouldContainExactly listOf(musl, muslUtils, curl, lodash)
        }

        listOf(
            "pkg:maven/com.google.guava/guava@33.7.1-jre" to "com.google.guava:guava",
            "pkg:npm/%40angular/core@17.0.0" to "@angular/core",
            "pkg:golang/github.com/gin-gonic/gin@1.9.0" to "github.com/gin-gonic/gin",
            "pkg:apk/alpine/musl@1.2.6-r2" to "musl",
            "pkg:deb/debian/curl@7.50.3-1" to "curl",
            "pkg:pypi/requests@2.31.0" to "requests",
        ).forEach { (value, name) ->
            test("names the package of $value as its ecosystem writes it: $name") {
                val purl = purl(value)

                val label = labelPackageName(purl)

                label shouldBe name
            }
        }
    })
