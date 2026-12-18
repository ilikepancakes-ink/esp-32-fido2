package ink.ilikepancakes.fidokey.companion

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import ink.ilikepancakes.fidokey.companion.ui.CompanionApp
import ink.ilikepancakes.fidokey.companion.ui.CompanionTheme

/**
 * Single activity. FragmentActivity (not plain ComponentActivity)
 * because BiometricPrompt requires it.
 */
class MainActivity : FragmentActivity() {

    private val viewModel: CompanionViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            CompanionTheme {
                CompanionApp(activity = this, viewModel = viewModel)
            }
        }
    }
}
