package com.gordon.scep.client

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.StrictMode
import android.security.KeyChain
import android.view.Menu
import android.view.View
import android.widget.Spinner
import android.widget.TextView
import java.net.MalformedURLException
import java.security.NoSuchAlgorithmException

class MainActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Inflate the menu; this adds items to the action bar if it is present.
        menuInflater.inflate(R.menu.menu_main, menu)
        return true
    }

    fun genKey(view: View) {
        val urI = findViewById<TextView>(R.id.ScepURL)
        val sURI = urI.text.toString()

        val iKeyLen = findViewById<Spinner>(R.id.spinner1)
        val isKeyLen = iKeyLen.selectedItem.toString().toInt()

        val tVCname = findViewById<TextView>(R.id.CommonName)
        val tVPassword = findViewById<TextView>(R.id.Password)

        // Enable some policies
        val policy = StrictMode.ThreadPolicy.Builder().permitAll().build()
        StrictMode.setThreadPolicy(policy)

        try {
            val keystore = ScepClient.certReq(
                sURI,
                tVCname.text.toString(),
                tVPassword.text.toString(),
                isKeyLen
            )

            val intent = KeyChain.createInstallIntent()
            intent.putExtra(KeyChain.EXTRA_PKCS12, keystore)
            startActivity(intent)

        } catch (e: MalformedURLException) {
            e.printStackTrace()
        } catch (e: NoSuchAlgorithmException) {
            e.printStackTrace()
        } catch (e: Exception) {
            e.printStackTrace()
        }
    }
}
