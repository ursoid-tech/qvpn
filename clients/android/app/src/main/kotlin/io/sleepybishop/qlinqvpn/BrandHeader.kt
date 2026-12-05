package io.sleepybishop.qlinqvpn

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp

@Composable
fun BrandHeader(modifier: Modifier = Modifier) {
    // Natural height lets the product title grow with the system font size.
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Image(
            painter = painterResource(R.drawable.ursoid_logo),
            contentDescription = "URSOID",
            modifier = Modifier.width(184.dp),
        )
        Text("qlinq-vpn", style = MaterialTheme.typography.titleLarge)
    }
}
