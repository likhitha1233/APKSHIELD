/**
 * Frida hook for SMS broadcast receiver detection.
 * Hooks SMS receivers to detect OTP interception.
 */

Java.perform(function() {
    try {
        // Hook BroadcastReceiver.onReceive
        var BroadcastReceiver = Java.use("android.content.BroadcastReceiver");
        
        BroadcastReceiver.onReceive.implementation = function(context, intent) {
            console.log("[BROADCAST] onReceive called");
            console.log("[BROADCAST] Action: " + intent.action);
            
            // Check for SMS received action
            if (intent.action === "android.provider.Telephony.SMS_RECEIVED") {
                console.log("[SMS] SMS broadcast received - possible OTP interception");
                
                // Try to extract SMS content
                try {
                    var extras = intent.getExtras();
                    if (extras !== null) {
                        var pdus = extras.get("pdus");
                        if (pdus !== null) {
                            console.log("[SMS] SMS PDUs detected");
                            send({
                                type: "sms_interception",
                                severity: "CRITICAL",
                                class_name: this.$className,
                                method_signature: "onReceive(Context, Intent)",
                                description: "SMS broadcast receiver registered - possible OTP interception",
                                evidence_weight: 11.7
                            });
                        }
                    }
                } catch (e) {
                    console.log("[SMS] Error extracting SMS content: " + e);
                }
            }
            
            return this.onReceive(context, intent);
        };
        
        console.log("[FRIDA] SMS broadcast receiver hook installed successfully");
        
    } catch (e) {
        console.log("[FRIDA] Error hooking SMS receiver: " + e);
    }
});
