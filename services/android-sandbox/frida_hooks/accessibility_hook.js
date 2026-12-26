/**
 * Frida hook for accessibility service overlay detection.
 * Hooks accessibility service methods to detect overlay attacks.
 */

Java.perform(function() {
    try {
        // Hook AccessibilityService.onAccessibilityEvent
        var AccessibilityService = Java.use("android.accessibilityservice.AccessibilityService");
        
        AccessibilityService.onAccessibilityEvent.implementation = function(event) {
            console.log("[ACCESSIBILITY] onAccessibilityEvent called");
            console.log("[ACCESSIBILITY] Event type: " + event.eventType);
            console.log("[ACCESSIBILITY] Package name: " + event.packageName);
            
            // Check for suspicious overlay behavior
            // NOTE: eventType 32 is TYPE_WINDOW_STATE_CHANGED (this comment
            // previously mislabeled it TYPE_WINDOW_CONTENT_CHANGED, which is
            // 2048). The numeric check below was already correct - it
            // matches the exact event type used in the source spec's own
            // illustrative overlay-attack example - only this label was wrong.
            if (event.eventType === 32) { // TYPE_WINDOW_STATE_CHANGED
                console.log("[ACCESSIBILITY] SUSPICIOUS: Window content changed - possible overlay attack");
                send({
                    type: "accessibility_overlay",
                    severity: "CRITICAL",
                    class_name: this.$className,
                    method_signature: "onAccessibilityEvent(AccessibilityEvent)",
                    description: "Accessibility service monitoring window content changes - possible overlay attack",
                    evidence_weight: 11.7
                });
            }
            
            return this.onAccessibilityEvent(event);
        };
        
        console.log("[FRIDA] Accessibility service hook installed successfully");
        
    } catch (e) {
        console.log("[FRIDA] Error hooking accessibility service: " + e);
    }
});
