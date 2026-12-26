/**
 * Frida hook for network exfiltration detection.
 * Hooks HTTP/HTTPS calls to detect data exfiltration.
 */

Java.perform(function() {
    try {
        // Hook HttpURLConnection
        var HttpURLConnection = Java.use("java.net.HttpURLConnection");
        
        HttpURLConnection.connect.implementation = function() {
            console.log("[NETWORK] HttpURLConnection.connect called");
            console.log("[NETWORK] URL: " + this.getURL().toString());
            
            var url = this.getURL().toString();
            
            // Check for suspicious endpoints
            if (url.includes("http://") && !url.includes("google.com") && !url.includes("example.com")) {
                console.log("[NETWORK] SUSPICIOUS: HTTP connection to non-standard endpoint");
                send({
                    type: "network_exfiltration",
                    severity: "HIGH",
                    class_name: this.$className,
                    method_signature: "connect()",
                    description: "HTTP connection to suspicious endpoint - possible data exfiltration",
                    evidence_weight: 7.8,
                    ioc: url
                });
            }
            
            return this.connect();
        };
        
        // Hook OutputStream.write for exfiltrated data
        var OutputStream = Java.use("java.io.OutputStream");
        
        OutputStream.write.overload('[B').implementation = function(data) {
            console.log("[NETWORK] OutputStream.write called with " + data.length + " bytes");
            
            // Check for large data transfers (possible exfiltration)
            if (data.length > 1000) {
                console.log("[NETWORK] SUSPICIOUS: Large data transfer detected");
                send({
                    type: "data_exfiltration",
                    severity: "HIGH",
                    class_name: this.$className,
                    method_signature: "write(byte[])",
                    description: "Large data transfer detected - possible exfiltration",
                    evidence_weight: 7.8
                });
            }
            
            return this.write(data);
        };
        
        console.log("[FRIDA] Network hooks installed successfully");
        
    } catch (e) {
        console.log("[FRIDA] Error hooking network calls: " + e);
    }
});
