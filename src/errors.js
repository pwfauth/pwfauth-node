/** Base class for every error this client raises. */
export class PwfError extends Error {
    constructor(message, options) {
        super(message, options);
        this.name = 'PwfError';
    }
}

/** The license server answered, but not with a usable API reply. */
export class PwfHttpError extends PwfError {
    /**
     * @param {number} status          HTTP status, or 0 when the request never completed.
     * @param {string} message         Human-readable explanation.
     * @param {string} responseSnippet First part of the body, for diagnosis.
     */
    constructor(status, message, responseSnippet = '', options) {
        super(message, options);
        this.name = 'PwfHttpError';
        this.status = status;
        this.responseSnippet = responseSnippet;
    }
}

/** The envelope failed to verify or decrypt. Almost always the wrong app secret. */
export class PwfCryptoError extends PwfError {
    constructor(message, options) {
        super(message, options);
        this.name = 'PwfCryptoError';
    }
}

/**
 * An encrypted endpoint answered with an UNENCRYPTED "success". The license server
 * encrypts every reply of these endpoints once it has accepted the app secret; only
 * refusals travel as plain JSON. A plain success therefore did not come from PWF Auth —
 * a proxy, a hosts-file redirect or a fake server sent it. Never unlock the app on it.
 */
export class PwfSecurityError extends PwfError {
    constructor(message, options) {
        super(message, options);
        this.name = 'PwfSecurityError';
    }
}

/**
 * The license server answered, and refused: thrown by the calls that return a value
 * instead of a PwfResponse (user variables, add-ons, protected files). `errorCode` is the
 * server's code (SESSION_EXPIRED, INVALID_NAME, TOO_MANY_VARS, ADDON_KEY_USED, NOT_FOUND
 * ...), the message is the server's sentence, safe to show the customer, and `response` is
 * the whole reply
 */
export class PwfRefusedError extends PwfError {
    constructor(response, options) {
        super(response?.message || response?.errorCode || 'The license server refused the request', options);
        this.name = 'PwfRefusedError';
        this.response = response;
        this.errorCode = response?.errorCode ?? '';
    }
}

/**
 * This machine has no id to bind a license to: Windows gave no MachineGuid, or a Linux or
 * macOS system has neither a machine id nor a host name. Thrown by the first call that
 * sends the id (login, accountLogin, createTrial ...) rather than sending a stand-in that
 * other PCs could share. A program with an id of its own passes it as the `hardwareId` option
 */
export class PwfHardwareIdError extends PwfError {
    constructor(message, options) {
        super(message, options);
        this.name = 'PwfHardwareIdError';
    }
}
