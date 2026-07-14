package wsmc.client;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

public final class TlsSupportSelfTest {
	public static void main(String[] args) throws Exception {
		String hostname = TlsSupport.normalizeHostname("example.com");
		SSLContext sslContext = SSLContext.getInstance("TLS");
		sslContext.init(null, null, null);
		SSLEngine sslEngine = sslContext.createSSLEngine(hostname, 443);

		TlsSupport.enableEndpointIdentification(sslEngine, hostname);

		SSLParameters parameters = sslEngine.getSSLParameters();
		check("HTTPS".equals(parameters.getEndpointIdentificationAlgorithm()),
				"HTTPS endpoint identification was not enabled");
		check(parameters.getServerNames() != null && parameters.getServerNames().size() == 1,
				"TLS SNI was not configured");
		check(parameters.getServerNames().get(0) instanceof SNIHostName,
				"TLS SNI has the wrong type");
		check(hostname.equalsIgnoreCase(((SNIHostName) parameters.getServerNames().get(0)).getAsciiName()),
				"TLS SNI hostname changed");

		boolean rejectedEmptyHostname = false;
		try {
			TlsSupport.normalizeHostname(" ");
		} catch (IllegalArgumentException expected) {
			rejectedEmptyHostname = true;
		}
		check(rejectedEmptyHostname, "Empty TLS hostname was accepted");

		System.out.println("TlsSupportSelfTest PASS");
	}

	private static void check(boolean condition, String message) {
		if (!condition) {
			throw new AssertionError(message);
		}
	}
}
