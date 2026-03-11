
(function() {
    'use strict';
    
    // === CONFIGURATION FOR FALSE POSITIVE REDUCTION ===
    const CONFIG = {
        // Minimum calls to trigger fingerprinting detection
        CANVAS_MIN_CALLS: 3,              // Canvas needs multiple operations to be fingerprinting
        NAVIGATOR_MIN_FREQUENCY: 5,       // Navigator props accessed frequently = legitimate
        SCREEN_MIN_FREQUENCY: 3,          // Screen props accessed often = legitimate  
        AUDIO_MIN_OPERATIONS: 2,          // Audio needs multiple nodes to be fingerprinting
        
        // Time windows for analyzing call patterns
        FINGERPRINTING_WINDOW_MS: 10000,  // 10 second window for coordinated calls
        BURST_DETECTION_MS: 1000,         // 1 second for detecting burst patterns
        
        // Thresholds for legitimate usage patterns
        MAX_LEGITIMATE_CANVAS_SIZE: 300,  // Small canvas likely legitimate
        MIN_FINGERPRINTING_ENTROPY: 50,   // Minimum data complexity for fingerprinting
    };
    
    // === ENHANCED EVENT LOGGER ===
    window.fingerprintingEvents = [];
    window.legitimateEvents = [];  // Track filtered out events
    
    // Call frequency tracking
    const callFrequency = {
        canvas: { count: 0, firstCall: 0, lastCall: 0, sizes: [] },
        navigator: { props: {}, totalCalls: 0 },
        screen: { props: {}, totalCalls: 0 },
        audio: { contexts: 0, operations: 0, startTime: 0 },
        webgl: { calls: 0, startTime: 0 }
    };
    
    function logFingerprintingAttempt(type, method, dataHash, details = {}) {
        const event = {
            timestamp: Date.now(),
            type: type,
            method: method,
            dataHash: dataHash,
            details: details,
            url: window.location.href,
            userAgent: navigator.userAgent.substring(0, 100)
        };
        
        // Apply enhanced filtering
        if (isLegitimateUsage(type, method, details)) {
            window.legitimateEvents.push({...event, reason: 'filtered_as_legitimate'});
            return; // Don't log as fingerprinting
        }
        
        window.fingerprintingEvents.push(event);
        console.log(` FP-EVENT [${type}]: ${method}`, { hash: dataHash, details });
    }
    
    // === ENHANCED LEGITIMACY DETECTION ===
    function isLegitimateUsage(type, method, details) {
        const now = Date.now();
        
        switch (type) {
            case 'canvas':
                return isLegitimateCanvasUsage(method, details, now);
            case 'navigator':
                return isLegitimateNavigatorUsage(method, details, now);
            case 'screen':
                return isLegitimateScreenUsage(method, details, now);
            case 'audio':
                return isLegitimateAudioUsage(method, details, now);
            case 'webgl':
                return isLegitimateWebGLUsage(method, details, now);
            default:
                return false;
        }
    }
    
    function isLegitimateCanvasUsage(method, details, now) {
        const canvasTracker = callFrequency.canvas;
        
        // Track canvas operations
        canvasTracker.count++;
        canvasTracker.lastCall = now;
        if (canvasTracker.firstCall === 0) canvasTracker.firstCall = now;
        
        if (details.size) {
            canvasTracker.sizes.push(details.size);
        }
        
        // LEGITIMATE PATTERNS:
        
        // 1. Small canvas operations (likely UI elements)
        if (details.size && Math.max(...details.size) <= CONFIG.MAX_LEGITIMATE_CANVAS_SIZE) {
            return true;
        }
        
        // 2. Single canvas operation without coordinated activity
        if (canvasTracker.count === 1) {
            return true; // First call is often legitimate
        }
        
        // 3. Infrequent calls (not burst pattern typical of fingerprinting)
        const timeSinceFirst = now - canvasTracker.firstCall;
        if (canvasTracker.count < CONFIG.CANVAS_MIN_CALLS && timeSinceFirst > CONFIG.BURST_DETECTION_MS) {
            return true;
        }
        
        // 4. Standard drawing operations (not toDataURL harvesting)
        if (method === 'fillText' && details.textLength && details.textLength < 50) {
            return true; // Short text likely legitimate UI
        }
        
        return false; // Likely fingerprinting
    }
    
    function isLegitimateNavigatorUsage(method, details, now) {
        const navTracker = callFrequency.navigator;
        
        // Track property access
        if (!navTracker.props[method]) {
            navTracker.props[method] = { count: 0, firstAccess: now };
        }
        navTracker.props[method].count++;
        navTracker.totalCalls++;
        
        // LEGITIMATE PATTERNS:
        
        // 1. High frequency access (normal app usage)
        if (navTracker.props[method].count >= CONFIG.NAVIGATOR_MIN_FREQUENCY) {
            return true;
        }
        
        // 2. Common properties accessed by legitimate apps
        const legitimateProps = ['userAgent', 'language', 'platform', 'cookieEnabled'];
        if (legitimateProps.includes(method) && navTracker.props[method].count <= 3) {
            return true;
        }
        
        // 3. Single property access (not coordinated fingerprinting)
        if (navTracker.totalCalls < 3) {
            return true;
        }
        
        return false;
    }
    
    function isLegitimateScreenUsage(method, details, now) {
        const screenTracker = callFrequency.screen;
        
        if (!screenTracker.props[method]) {
            screenTracker.props[method] = { count: 0, firstAccess: now };
        }
        screenTracker.props[method].count++;
        screenTracker.totalCalls++;
        
        // LEGITIMATE PATTERNS:
        
        // 1. Frequent access for responsive design
        if (screenTracker.props[method].count >= CONFIG.SCREEN_MIN_FREQUENCY) {
            return true;
        }
        
        // 2. Basic screen properties for layout
        if (['width', 'height'].includes(method) && screenTracker.props[method].count <= 2) {
            return true;
        }
        
        return false;
    }
    
    function isLegitimateAudioUsage(method, details, now) {
        const audioTracker = callFrequency.audio;
        
        if (method === 'AudioContext') {
            audioTracker.contexts++;
            if (audioTracker.startTime === 0) audioTracker.startTime = now;
        } else {
            audioTracker.operations++;
        }
        
        // LEGITIMATE PATTERNS:
        
        // 1. Single AudioContext creation (normal app)
        if (audioTracker.contexts === 1 && audioTracker.operations === 0) {
            return true;
        }
        
        // 2. Audio operations with user interaction context
        if (details.userInitiated || details.sampleRate === 44100) { // Standard sample rate
            return true;
        }
        
        // 3. Not enough operations for fingerprinting
        if (audioTracker.operations < CONFIG.AUDIO_MIN_OPERATIONS) {
            return true;
        }
        
        return false;
    }
    
    function isLegitimateWebGLUsage(method, details, now) {
        const webglTracker = callFrequency.webgl;
        
        webglTracker.calls++;
        if (webglTracker.startTime === 0) webglTracker.startTime = now;
        
        // LEGITIMATE patterns:
        
        // 1. Single WebGL call (normal graphics)
        if (webglTracker.calls === 1) {
            return true;
        }
        
        // 2. Standard parameters (not fingerprinting-specific)
        if (method === 'getParameter') {
            const commonParams = ['VERSION', 'RENDERER', 'VENDOR'];
            if (!commonParams.some(param => details.parameter?.toString().includes(param))) {
                return true; // Not accessing fingerprinting-specific parameters
            }
        }
        
        return false;
    }
    
    // Simple hash function for data correlation
    function simpleHash(str) {
        let hash = 0;
        if (str.length === 0) return hash;
        for (let i = 0; i < str.length; i++) {
            const char = str.charCodeAt(i);
            hash = ((hash << 5) - hash) + char;
            hash = hash & hash; // Convert to 32-bit integer
        }
        return Math.abs(hash).toString(16);
    }
    
    // === ENHANCED CANVAS FINGERPRINTING DETECTION ===
    
    const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function(...args) {
        const result = originalToDataURL.apply(this, args);
        const dataHash = simpleHash(result.substring(0, 200));
        
        logFingerprintingAttempt('canvas', 'toDataURL', dataHash, {
            format: args[0] || 'image/png',
            size: [this.width, this.height],
            dataLength: result.length,
            hasImageData: result.length > 1000 // Significant data suggests fingerprinting
        });
        
        return result;
    };
    
    const originalFillText = CanvasRenderingContext2D.prototype.fillText;
    CanvasRenderingContext2D.prototype.fillText = function(text, x, y, ...args) {
        const textHash = simpleHash(text + this.font + x + y);
        
        logFingerprintingAttempt('canvas', 'fillText', textHash, {
            textLength: text ? text.length : 0,
            font: this.font,
            coordinates: [x, y],
            isComplexText: text && (
                text.length > 20 || 
                /[^\w\s]/.test(text) || // Contains special characters
                text.includes('emoji') ||
                text.includes('fingerprint')
            )
        });
        
        return originalFillText.apply(this, [text, x, y, ...args]);
    };
    
    // === ENHANCED WEBGL DETECTION ===
    
    const originalGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function(contextType, ...args) {
        const context = originalGetContext.apply(this, [contextType, ...args]);
        
        if (context && (contextType.includes('webgl') || contextType === 'experimental-webgl')) {
            const originalGetParameter = context.getParameter;
            context.getParameter = function(parameter) {
                const result = originalGetParameter.apply(this, arguments);
                const paramHash = simpleHash(parameter + ':' + result);
                
                logFingerprintingAttempt('webgl', 'getParameter', paramHash, {
                    parameter: parameter,
                    hasResult: !!result,
                    isFingerprintingParam: isFingerprintingParameter(parameter)
                });
                
                return result;
            };
        }
        
        return context;
    };
    
    function isFingerprintingParameter(parameter) {
        const fingerprintingParams = [
            'RENDERER', 'VENDOR', 'VERSION',
            'SHADING_LANGUAGE_VERSION', 'EXTENSIONS'
        ];
        return fingerprintingParams.some(fp => 
            parameter?.toString().includes(fp)
        );
    }
    
    // === ENHANCED AUDIO FINGERPRINTING DETECTION ===
    
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (AudioContext) {
        const OriginalAudioContext = AudioContext;
        
        const AudioContextWrapper = function(...args) {
            const context = new OriginalAudioContext(...args);
            const contextHash = simpleHash(context.sampleRate + ':' + context.state);
            
            logFingerprintingAttempt('audio', 'AudioContext', contextHash, {
                sampleRate: context.sampleRate,
                state: context.state,
                userInitiated: document.hasStoredUserActivation || false
            });
            
            return context;
        };
        
        AudioContextWrapper.prototype = OriginalAudioContext.prototype;
        window.AudioContext = AudioContextWrapper;
        if (window.webkitAudioContext) {
            window.webkitAudioContext = AudioContextWrapper;
        }
    }
    
    // === ENHANCED NAVIGATOR DETECTION ===
    
    const legitimateNavProps = ['userAgent', 'language', 'platform', 'cookieEnabled', 'onLine'];
    const suspiciousNavProps = ['hardwareConcurrency', 'deviceMemory', 'plugins', 'mimeTypes'];
    
    [...legitimateNavProps, ...suspiciousNavProps].forEach(prop => {
        if (navigator[prop] !== undefined) {
            try {
                const originalValue = navigator[prop];
                const propHash = simpleHash(prop + ':' + JSON.stringify(originalValue));
                
                let accessCount = 0;
                Object.defineProperty(navigator, prop, {
                    get: function() {
                        accessCount++;
                        
                        // Only log suspicious properties or excessive access
                        const shouldLog = suspiciousNavProps.includes(prop) || accessCount > 5;
                        
                        if (shouldLog && (accessCount === 1 || accessCount % 10 === 0)) {
                            logFingerprintingAttempt('navigator', prop, propHash, {
                                accessCount: accessCount,
                                hasValue: !!originalValue,
                                isSuspicious: suspiciousNavProps.includes(prop)
                            });
                        }
                        
                        return originalValue;
                    },
                    configurable: true
                });
            } catch (e) {
                
            }
        }
    });
    
    // === ENHANCED SCREEN DETECTION ===
    
    const screenProps = ['width', 'height', 'colorDepth', 'pixelDepth'];
    screenProps.forEach(prop => {
        if (screen[prop] !== undefined) {
            try {
                const originalValue = screen[prop];
                const propHash = simpleHash('screen.' + prop + ':' + originalValue);
                
                let accessCount = 0;
                Object.defineProperty(screen, prop, {
                    get: function() {
                        accessCount++;
                        
                        // More lenient for screen properties (often used for responsive design)
                        if (accessCount === 1 || (accessCount > CONFIG.SCREEN_MIN_FREQUENCY && accessCount % 10 === 0)) {
                            logFingerprintingAttempt('screen', prop, propHash, {
                                accessCount: accessCount,
                                value: originalValue,
                                likelyResponsiveDesign: accessCount > CONFIG.SCREEN_MIN_FREQUENCY
                            });
                        }
                        
                        return originalValue;
                    },
                    configurable: true
                });
            } catch (e) {
                // Some properties might not be configurable
            }
        }
    });
    
    // === TIMEZONE DETECTION (More Lenient) ===
    
    const originalGetTimezoneOffset = Date.prototype.getTimezoneOffset;
    let timezoneCallCount = 0;
    Date.prototype.getTimezoneOffset = function() {
        const result = originalGetTimezoneOffset.call(this);
        timezoneCallCount++;
        
        // Only log if called multiple times (single call is often legitimate)
        if (timezoneCallCount > 2) {
            const timezoneHash = simpleHash('timezone:' + result);
            
            logFingerprintingAttempt('timezone', 'getTimezoneOffset', timezoneHash, {
                offset: result,
                callCount: timezoneCallCount
            });
        }
        
        return result;
    };
    
    // === ENHANCED SUMMARY FUNCTIONS ===
    
    window.getFingerprintingSummary = function() {
        const breakdown = {};
        const methodBreakdown = {};
        const hashToTimestamp = {};
        
        window.fingerprintingEvents.forEach(event => {
            breakdown[event.type] = (breakdown[event.type] || 0) + 1;
            const methodKey = `${event.type}.${event.method}`;
            methodBreakdown[methodKey] = (methodBreakdown[methodKey] || 0) + 1;
            hashToTimestamp[event.dataHash] = event.timestamp;
        });
        
        return {
            total: window.fingerprintingEvents.length,
            breakdown: breakdown,
            methodBreakdown: methodBreakdown,
            hashToTimestamp: hashToTimestamp,
            events: window.fingerprintingEvents,
            system_type: 'enhanced_fingerprint_detector',
            
            // Enhanced statistics
            legitimateEventsFiltered: window.legitimateEvents.length,
            falsePositiveReduction: {
                totalAPICallsDetected: window.fingerprintingEvents.length + window.legitimateEvents.length,
                filteredAsLegitimate: window.legitimateEvents.length,
                flaggedAsFingerprinting: window.fingerprintingEvents.length,
                filterEfficiency: window.legitimateEvents.length / (window.fingerprintingEvents.length + window.legitimateEvents.length)
            }
        };
    };
    
    // === LEGITIMACY REPORT ===
    
    window.getLegitimacyReport = function() {
        const legitimateByType = {};
        window.legitimateEvents.forEach(event => {
            legitimateByType[event.type] = (legitimateByType[event.type] || 0) + 1;
        });
        
        return {
            totalLegitimate: window.legitimateEvents.length,
            legitimateByType: legitimateByType,
            legitimateEvents: window.legitimateEvents.slice(-10), // Last 10 for debugging
            callFrequencyStats: callFrequency
        };
    };
    
    console.log('Enhanced Fingerprinting Detection Loaded (False Positive Reduction Enabled)');
    
})();