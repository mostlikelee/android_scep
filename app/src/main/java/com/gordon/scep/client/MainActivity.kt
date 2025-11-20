package com.gordon.scep.client

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.StrictMode
import android.security.KeyChain
import android.util.Log
import android.view.Menu
import android.view.View
import android.widget.Spinner
import android.widget.TextView
import java.net.MalformedURLException
import java.security.NoSuchAlgorithmException

class MainActivity : Activity() {

    companion object {
        private const val TAG = "MainActivity"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        Log.d(TAG, "onCreate: App started")
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Inflate the menu; this adds items to the action bar if it is present.
        menuInflater.inflate(R.menu.menu_main, menu)
        return true
    }

    fun genKey(view: View) {
        Log.d(TAG, "genKey: Enroll button clicked")

        val urI = findViewById<TextView>(R.id.ScepURL)
        val sURI = urI.text.toString()
        Log.d(TAG, "genKey: SCEP URL = $sURI")

        val iKeyLen = findViewById<Spinner>(R.id.spinner1)
        val isKeyLen = iKeyLen.selectedItem.toString().toInt()
        Log.d(TAG, "genKey: Key length = $isKeyLen")

        val tVCname = findViewById<TextView>(R.id.CommonName)
        val tVPassword = findViewById<TextView>(R.id.Password)
        Log.d(TAG, "genKey: Subject DN = ${tVCname.text}")
        Log.d(TAG, "genKey: Password length = ${tVPassword.text.length}")

        // Enable some policies
        val policy = StrictMode.ThreadPolicy.Builder().permitAll().build()
        StrictMode.setThreadPolicy(policy)
        Log.d(TAG, "genKey: StrictMode policy set")

        try {
            Log.i(TAG, "genKey: Starting SCEP enrollment...")
            val keystore = ScepClient.certReq(
                sURI,
                tVCname.text.toString(),
                tVPassword.text.toString(),
                isKeyLen
            )
            Log.i(TAG, "genKey: SCEP enrollment successful! Keystore size = ${keystore.size} bytes")

            val intent = KeyChain.createInstallIntent()
            intent.putExtra(KeyChain.EXTRA_PKCS12, keystore)
            Log.d(TAG, "genKey: Launching certificate installer")
            startActivity(intent)

        } catch (e: MalformedURLException) {
            Log.e(TAG, "genKey: Invalid URL format", e)
            e.printStackTrace()
        } catch (e: NoSuchAlgorithmException) {
            Log.e(TAG, "genKey: Cryptographic algorithm not available", e)
            e.printStackTrace()
        } catch (e: Exception) {
            Log.e(TAG, "genKey: Enrollment failed", e)
            e.printStackTrace()
        }
    }
}
