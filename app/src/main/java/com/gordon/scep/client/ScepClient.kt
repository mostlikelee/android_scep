package com.gordon.scep.client

import android.util.Log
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

    private const val TAG = "ScepClient"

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
        Log.i(TAG, "certReq: Starting SCEP enrollment")
        Log.d(TAG, "certReq: URL = $enrollmentURL")
        Log.d(TAG, "certReq: Entity = $entityName")
        Log.d(TAG, "certReq: Key length = $keyLength")

        // Load BouncyCastle
        Security.addProvider(BouncyCastleProvider())
        Log.d(TAG, "certReq: BouncyCastle provider loaded")

        val server = URL(enrollmentURL)
        Log.d(TAG, "certReq: Server URL parsed successfully")

        val verifier = OptimisticCertificateVerifier()
        val client = Client(server, verifier)
        Log.d(TAG, "certReq: SCEP client created")

        Log.i(TAG, "certReq: Generating RSA key pair ($keyLength bits)...")
        val keyGen = KeyPairGenerator.getInstance("RSA")
        keyGen.initialize(keyLength)
        val keyPair = keyGen.genKeyPair()
        Log.i(TAG, "certReq: Key pair generated successfully")

        val entity = X500Name(entityName)
        Log.d(TAG, "certReq: X500 name parsed")

        // Create a self-signed cert to sign the PKCS7 envelope
        val v3CertGen = JcaX509v3CertificateBuilder(
            entity,
            BigInteger.valueOf(1),
            Date(System.currentTimeMillis()),
            Date(System.currentTimeMillis() + (1000L * 60 * 60 * 24 * 100)),
            entity,
            keyPair.public
        )

        Log.i(TAG, "certReq: Creating self-signed certificate...")
        val csb = JcaContentSignerBuilder("SHA256withRSA")
        val cs = csb.build(keyPair.private)
        val certH = v3CertGen.build(cs)
        val converter = JcaX509CertificateConverter()
        val cert = converter.getCertificate(certH)
        Log.i(TAG, "certReq: Self-signed certificate created")

        // Generate the CSR
        Log.i(TAG, "certReq: Building CSR...")
        val crb = JcaPKCS10CertificationRequestBuilder(entity, keyPair.public)

        // Set the password
        val passwordAttr = DERPrintableString(password)
        crb.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword, passwordAttr)
        Log.d(TAG, "certReq: Challenge password added to CSR")

        // Send the enrollment request
        Log.i(TAG, "certReq: Sending enrollment request to SCEP server...")
        val response = try {
            client.enrol(cert, keyPair.private, crb.build(cs), "NDESCA")
        } catch (e: Exception) {
            Log.e(TAG, "certReq: Enrollment failed!", e)
            e.printStackTrace()
            return ByteArray(0)
        }
        Log.i(TAG, "certReq: Received response from SCEP server")

        val certz = arrayOfNulls<Certificate>(1)
        // Automatic enrollment, so this should be issued
        if (response.isSuccess) {
            Log.i(TAG, "certReq: Enrollment successful!")
            val store: CertStore = response.certStore
            val certs: Collection<*> = store.getCertificates(null)
            Log.d(TAG, "certReq: Certificate store contains ${certs.size} certificate(s)")

            val ir = certs.iterator() as Iterator<Certificate>

            var i = 0
            while (ir.hasNext()) {
                certz[i] = ir.next()
                Log.d(TAG, "certReq: Extracted certificate: ${certz[i]}")
            }
        } else if (response.isPending) {
            Log.w(TAG, "certReq: Enrollment is PENDING - requires CA admin approval")
            return ByteArray(0)
        } else {
            Log.e(TAG, "certReq: Enrollment FAILED - certificate not issued")
            return ByteArray(0)
        }

        Log.i(TAG, "certReq: Creating PKCS#12 keystore...")
        val keyStore = KeyStore.getInstance("PKCS12", "BC")
        keyStore.load(null, null)

        keyStore.setKeyEntry(
            "mykey",
            keyPair.private as Key,
            "Password1!".toCharArray(),
            certz
        )
        Log.d(TAG, "certReq: Private key and certificate added to keystore")

        val bout = ByteArrayOutputStream()
        keyStore.store(bout, "Password1!".toCharArray()) // This is the password to open the .p12

        val keystoreBytes = bout.toByteArray()
        bout.close()

        Log.i(TAG, "certReq: PKCS#12 keystore created successfully (${keystoreBytes.size} bytes)")
        return keystoreBytes
    }
}
