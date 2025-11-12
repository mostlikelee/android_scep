package com.gordon.scep.client

import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import org.jscep.client.Client
import org.jscep.client.verification.OptimisticCertificateVerifier
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.URL
import java.security.*
import java.security.cert.CertStore
import java.security.cert.CertStoreException
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.util.*

object ScepClient {

    @Throws(
        CertStoreException::class,
        NoSuchAlgorithmException::class,
        CertificateException::class,
        KeyStoreException::class,
        NoSuchProviderException::class,
        IOException::class
    )
    fun certReq(
        enrollmentURL: String,
        entityName: String,
        password: String,
        keyLength: Int
    ): ByteArray {
        // Load BouncyCastle
        Security.addProvider(BouncyCastleProvider())

        val server = URL(enrollmentURL)

        val verifier = OptimisticCertificateVerifier()
        val client = Client(server, verifier)

        val keyGen = KeyPairGenerator.getInstance("RSA")
        keyGen.initialize(keyLength)
        val keyPair = keyGen.genKeyPair()

        val entity = X500Name(entityName)

        // Create a self-signed cert to sign the PKCS7 envelope
        val v3CertGen = JcaX509v3CertificateBuilder(
            entity,
            BigInteger.valueOf(1),
            Date(System.currentTimeMillis()),
            Date(System.currentTimeMillis() + (1000L * 60 * 60 * 24 * 100)),
            entity,
            keyPair.public
        )

        val csb = JcaContentSignerBuilder("SHA256withRSA")
        val cs = csb.build(keyPair.private)
        val certH = v3CertGen.build(cs)
        val converter = JcaX509CertificateConverter()
        val cert = converter.getCertificate(certH)

        // Generate the CSR
        val crb = JcaPKCS10CertificationRequestBuilder(entity, keyPair.public)

        // Set the password
        val passwordAttr = DERPrintableString(password)
        crb.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword, passwordAttr)

        // Send the enrollment request
        val response = try {
            client.enrol(cert, keyPair.private, crb.build(cs), "NDESCA")
        } catch (e: Exception) {
            e.printStackTrace()
            return ByteArray(0)
        }

        val certz = arrayOfNulls<Certificate>(1)
        // Automatic enrollment, so this should be issued
        if (response.isSuccess) {
            val store: CertStore = response.certStore
            val certs: Collection<*> = store.getCertificates(null)

            val ir = certs.iterator() as Iterator<Certificate>

            var i = 0
            while (ir.hasNext()) {
                certz[i] = ir.next()
                println(certz[i])
            }
        }

        val keyStore = KeyStore.getInstance("PKCS12", "BC")
        keyStore.load(null, null)

        keyStore.setKeyEntry(
            "mykey",
            keyPair.private as Key,
            "Password1!".toCharArray(),
            certz
        )

        val bout = ByteArrayOutputStream()
        keyStore.store(bout, "Password1!".toCharArray()) // This is the password to open the .p12

        val keystoreBytes = bout.toByteArray()
        bout.close()

        return keystoreBytes
    }
}
