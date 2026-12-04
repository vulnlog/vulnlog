// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import com.github.packageurl.PackageURL
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.Purl
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class PurlParserTest :
    FunSpec({

        test("a PURL with a namespace splits into all its parts") {
            val purl = PackageURL("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")

            val parsed = parsePurl(purl)

            parsed shouldBe
                Purl(
                    value = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    ecosystem = Ecosystem("maven"),
                    namespace = "org.apache.logging.log4j",
                    name = "log4j-core",
                    version = "2.14.1",
                )
        }

        test("a PURL without a namespace or version leaves both null") {
            val purl = PackageURL("pkg:npm/lodash")

            val parsed = parsePurl(purl)

            parsed shouldBe
                Purl(
                    value = "pkg:npm/lodash",
                    ecosystem = Ecosystem("npm"),
                    namespace = null,
                    name = "lodash",
                    version = null,
                )
        }

        test("the value is the canonical form, qualifiers included") {
            val purl = PackageURL("pkg:deb/debian/curl@7.50.3-1?distro=jessie&arch=i386")

            val parsed = parsePurl(purl)

            parsed.value shouldBe "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie"
        }

        listOf(
            "pkg:apk/alpine/musl@1.2.6-r2" to "apk",
            "pkg:bitbucket/birko/foobar@1.0" to "bitbucket",
            "pkg:golang/github.com/gin-gonic/gin@1.9.0" to "golang",
            "pkg:oci/app?repository_url=ghcr.io/acme/app&tag=1.0.0" to "oci",
        ).forEach { (value, ecosystem) ->
            test("the ecosystem of $value is $ecosystem") {
                val purl = PackageURL(value)

                val parsed = parsePurl(purl)

                parsed.ecosystem shouldBe Ecosystem(ecosystem)
            }
        }
    })
