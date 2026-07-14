package wsmc.client;

import java.util.Collections;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

/**
 * Applies the JSSE settings required for certificate hostname verification.
 */
final class TlsSupport {
	private static final String ENDPOINT_IDENTIFICATION_ALGORITHM = "HTTPS";

	private TlsSupport() {
	}

	static String normalizeHostname(String hostname) {
		if (hostname == null || hostname.isBlank()) {
			throw new IllegalArgumentException("TLS SNI hostname must not be empty");
		}
		return new SNIHostName(hostname).getAsciiName();
	}

	static void enableEndpointIdentification(SSLEngine sslEngine, String hostname) {
		SNIHostName serverName = new SNIHostName(hostname);
		SSLParameters sslParameters = sslEngine.getSSLParameters();
		sslParameters.setServerNames(Collections.singletonList(serverName));
		sslParameters.setEndpointIdentificationAlgorithm(ENDPOINT_IDENTIFICATION_ALGORITHM);
		sslEngine.setSSLParameters(sslParameters);
	}
}
