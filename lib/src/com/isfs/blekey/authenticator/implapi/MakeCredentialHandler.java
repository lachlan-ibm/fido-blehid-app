/*
 * Copyright IBM 2025, 2026
 */
package com.isfs.blekey.authenticator.implapi;

import com.isfs.blekey.authenticator.AuthenticatorAPI;
import com.isfs.blekey.authenticator.CredentialType;
import com.isfs.blekey.authenticator.Fido2Authenticator;
import com.isfs.blekey.authenticator.UpUvRequestCtx;
import com.isfs.blekey.authenticator.UxInteractionLock;
import com.isfs.blekey.authenticator.implapi.pin.PinSessionRegistry;
import com.isfs.blekey.authenticator.implapi.pin.PinUvAuthResult;
import com.isfs.blekey.authenticator.implapi.pin.PinVerifier;
import com.isfs.blekey.ctap.Ctap2StatusCode;
import com.isfs.blekey.ctap.CtapTxn;
import com.isfs.blekey.data.AppConfig;
import com.isfs.blekey.util.KeyUtils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * Handles the {@code makeCredential} CTAP command (0x01).
 *
 * <p>Owns {@code makeCredential()}, {@code executeMakeCredential()}, and
 * {@code handleResidentCredentialStorage()}.  Result type
 * {@link CredentialCreationResult} lives as a package-private top-level class at the
 * bottom of this file (§6g).</p>
 */
public class MakeCredentialHandler {

    private static final Logger logger = LoggerFactory.getLogger(MakeCredentialHandler.class);

    private MakeCredentialHandler() {}

    /**
     * Entry point for the {@code makeCredential} command (CTAP 0x01).
     * Defers behind a UP/UV prompt if user presence has not yet been collected.
     *
     * @return response bytes, {@code null} (deferred), or an error
     */
    public static byte[] makeCredential(CtapTxn txn, Map<Integer, Object> req) {
        logger.debug("makeCredential: starting credential creation");

        if (!PinSessionRegistry.loadAuthenticatedSession(txn)) {
            logger.debug("makeCredential: no PIN session for CID — using platform key");
            txn.setPasskey(null);
        }

        CredentialValidationResult validation =
            CredentialValidator.canMakeCredential(req, txn.getPasskey());
        if (!validation.isValid()) {
            logger.error("Credential validation failed: {}", validation.errorCode);
            return CtapResponse.error(validation.errorCode);
        }
        logger.debug("Creating credential of type: {}", validation.type);

        @SuppressWarnings("unchecked")
        String rpIdStr = (String) ((Map<String, Object>) req.get(0x02)).get("id");

        return UpUvGate.await(
            txn,
            "makeCredential",
            rpIdStr,
            UpUvGate.LatchStrategy.SYNC,
            UpUvRequestCtx.CeremonyType.MAKE_CREDENTIAL,
            () -> executeMakeCredential(validation, txn, req)
        );
    }

    // -------------------------------------------------------------------------
    // executeMakeCredential
    // -------------------------------------------------------------------------

    static byte[] executeMakeCredential(
            CredentialValidationResult validation,
            CtapTxn txn,
            Map<Integer, Object> req) throws Exception {

        CredentialOptions options = CredentialValidator.parseOptions(req);
        PinUvAuthResult pinUvResult;
        if (options.uv || req.containsKey(0x08 /* PIN_UV_AUTH_PARAM */)) {
            pinUvResult = PinVerifier.verify(req, txn);
            if (pinUvResult.errorCode != null) return CtapResponse.error(pinUvResult.errorCode);
        } else {
            pinUvResult = PinUvAuthResult.NO_VERIFICATION;
        }
        logger.debug("executeMakeCredential: req.uv={}; user verified={}",
                    options.uv, pinUvResult.userVerified);

        if (pinUvResult.userVerified) {
            int permissions = PinSessionRegistry.getPermissions(txn.getCid());
            if ((permissions & 0x01) == 0) {
                logger.error("executeMakeCredential: pinUvAuthToken missing mc permission, "
                           + "permissions=0x{}", Integer.toHexString(permissions));
                return CtapResponse.error(Ctap2StatusCode.UNAUTHORIZED_PERMISSION);
            }
            logger.debug("executeMakeCredential: mc permission verified, permissions=0x{}",
                         Integer.toHexString(permissions));
        }

        AttestationMaterial attestation =
            AttestationBuilder.loadAttestationMaterial(validation.type, txn);
        Fido2Authenticator authenticator =
            validateAndCreateAuthenticator(txn, req, validation.selectedAlg);
        if (authenticator == null) return CtapResponse.error(Ctap2StatusCode.OTHER);

        CredentialCreationResult credentialResult =
            AttestationBuilder.buildCredentialData(req, authenticator, attestation);
        if (!credentialResult.isSuccess()) return CtapResponse.error(credentialResult.errorCode);

        Ctap2StatusCode storeError = handleResidentCredentialStorage(
            validation.type, req, authenticator, txn);
        if (storeError != null) return CtapResponse.error(storeError);

        return AttestationBuilder.buildMakeCredentialResponse(
            credentialResult.authenticatorData,
            credentialResult.attestationStatement
        );
    }

    private static Fido2Authenticator validateAndCreateAuthenticator(
            CtapTxn txn, Map<Integer, Object> req, int coseAlg) {
        try {
            Fido2Authenticator a = (coseAlg == -48)
                ? new Fido2Authenticator("ML-DSA-44")
                : new Fido2Authenticator();
            byte[] rpIdBytes = CredentialSeedDeriver.extractRpIdBytes(req.get(0x02));
            AppConfig appConfig = AuthenticatorAPI.getAppConfig();

            if (txn.getPasskey() != null) {
                CredentialSeedDeriver.configureCredentialAnchor(
                    a, txn.getPasskey().getPrivateKey(), rpIdBytes, appConfig);
            } else {
                a.setSymKeys(KeyUtils.getPasskeySeed(rpIdBytes,
                    UxInteractionLock.get().getCachedIkm(), appConfig));
            }
            return a;
        } catch (IllegalArgumentException | IllegalStateException e) {
            logger.error("Authenticator creation failed: {}", e.getMessage());
            throw e;
        } catch (Exception e) {
            logger.error("Unexpected error creating authenticator", e);
            throw new RuntimeException("Failed to create authenticator: " + e.getMessage(), e);
        }
    }

    static Ctap2StatusCode handleResidentCredentialStorage(
            CredentialType type,
            Map<Integer, Object> req,
            Fido2Authenticator authenticator,
            CtapTxn txn) {
        if (type != CredentialType.RESIDENT) return null;
        Ctap2StatusCode storeResult = ResidentCredentialStore.storeResidentCredential(
            req, authenticator.getCredId(), txn.getPasskey(), txn);
        if (storeResult != null && storeResult != Ctap2StatusCode.SUCCESS) return storeResult;
        return null;
    }

}

// ---------------------------------------------------------------------------
// Result type co-located with MakeCredentialHandler (§6g)
// ---------------------------------------------------------------------------

/** Holds the built authenticator data + attestation statement, or an error code. */
class CredentialCreationResult {
    final byte[] authenticatorData;
    final Map<String, Object> attestationStatement;
    final Ctap2StatusCode errorCode;

    CredentialCreationResult(byte[] authenticatorData, Map<String, Object> attestationStatement) {
        this.authenticatorData = authenticatorData;
        this.attestationStatement = attestationStatement;
        this.errorCode = null;
    }

    CredentialCreationResult(Ctap2StatusCode errorCode) {
        this.authenticatorData = null;
        this.attestationStatement = null;
        this.errorCode = errorCode;
    }

    boolean isSuccess() { return errorCode == null; }
}
