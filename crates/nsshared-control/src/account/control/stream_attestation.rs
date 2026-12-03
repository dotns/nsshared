//! Once-per-stream runtime attestation; the authority owns stream state and locking.

use crate::{
    account::control::{
        ExchangeError, MembershipScope, NodeRuntimeFence, RuntimeDeclarationAccepted,
        RuntimeDeclarationRequestV2,
    },
    service::{Id, STREAM_ATTESTATION_STALE, STREAM_NOT_ATTESTED, StreamAttestationRef},
};
use nsshared_identity::keys::IdentityKey;

/// The runtime declaration an authority accepted on one bound stream.
///
/// The authority creates it from an authenticated `node.runtime.declare.v2`
/// only after committing the declaration or returning its exact retry receipt.
/// It lives as long as the stream and is never persisted. A later accepted
/// declaration on the same stream replaces it; a refused one clears it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamAttestation {
    /// Authenticated declaration signer.
    pub subject: IdentityKey,
    /// Home membership of the declared runtime.
    pub scope: MembershipScope,
    /// Declared runtime, including the authority epoch it was bound under.
    pub fence: NodeRuntimeFence,
    /// Bind evidence named by the declaration.
    pub bind_id: Id,
    /// Committed receipt of the attested declaration.
    pub accepted: RuntimeDeclarationAccepted,
}

/// The runtime an authenticated request uses for long admission.
///
/// For an enrolled gateway this is its home Service runtime, also for
/// contribution sessions in other Networks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttestedRuntime<'a> {
    /// Authenticated request signer.
    pub subject: &'a IdentityKey,
    /// Home membership of the runtime.
    pub scope: &'a MembershipScope,
    /// Runtime ID, generation and authority epoch carried by the request.
    pub fence: &'a NodeRuntimeFence,
}

/// The live bind and its last committed v2 declaration, read under the
/// writer serialization that issues the long grant or renewal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentBind<'a> {
    /// Current live bind evidence for the runtime.
    pub bind_id: Id,
    /// Last committed v2 declaration receipt for that bind, if any.
    pub declaration: Option<&'a RuntimeDeclarationAccepted>,
}

/// Typed refusal of a request that references a stream attestation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamAttestationRefusal {
    /// The stream holds no attestation for this runtime and reference.
    NotAttested,
    /// The referenced attestation no longer names the current bind or its
    /// last committed declaration.
    Stale,
}

impl StreamAttestationRefusal {
    /// The signed M6 Error code for a Service lease request.
    #[must_use]
    pub const fn service_code(self) -> &'static str {
        match self {
            Self::NotAttested => STREAM_NOT_ATTESTED,
            Self::Stale => STREAM_ATTESTATION_STALE,
        }
    }

    /// The Node liveness refusal reason for a heartbeat; the code is
    /// `attestation_required`.
    #[must_use]
    pub const fn liveness_reason(self) -> crate::account::control::NodeLivenessRefusalReason {
        match self {
            Self::NotAttested => {
                crate::account::control::NodeLivenessRefusalReason::StreamNotAttested
            }
            Self::Stale => crate::account::control::NodeLivenessRefusalReason::AttestationStale,
        }
    }
}

impl StreamAttestation {
    /// Builds the record for an authenticated v2 declaration and its committed receipt.
    /// # Errors
    /// Refuses an invalid declaration or a receipt for different request bytes.
    pub fn accepted(
        subject: IdentityKey,
        request: &RuntimeDeclarationRequestV2,
        receipt: &RuntimeDeclarationAccepted,
    ) -> Result<Self, ExchangeError> {
        let expected = RuntimeDeclarationAccepted::for_request_v2(request)?;
        if expected != *receipt || subject != request.declaration.binding.identity {
            return Err(ExchangeError::Binding);
        }
        Ok(Self {
            subject,
            scope: request.declaration.scope.clone(),
            fence: request.declaration.fence.clone(),
            bind_id: request.bind_id,
            accepted: expected,
        })
    }

    /// The reference a caller sends on later requests of this stream.
    #[must_use]
    pub const fn reference(&self) -> StreamAttestationRef {
        StreamAttestationRef {
            bind_id: self.bind_id,
            declaration_seq: self.accepted.declaration_seq,
        }
    }

    /// Decides a request that carries `reference` on a stream holding `stream`.
    ///
    /// Run it after authentication and the existing runtime, epoch and session
    /// checks, whose refusals take precedence, and before any lease decision,
    /// effect or replay of a logical retry. Read `current` under the writer
    /// serialization that issues the grant or renewal.
    /// # Errors
    /// Returns [`StreamAttestationRefusal::NotAttested`] when the stream has no
    /// attestation for this subject, membership, runtime and reference, and
    /// [`StreamAttestationRefusal::Stale`] when the attested bind or declaration
    /// is no longer current.
    pub fn check(
        stream: Option<&Self>,
        reference: StreamAttestationRef,
        runtime: AttestedRuntime<'_>,
        current: CurrentBind<'_>,
    ) -> Result<(), StreamAttestationRefusal> {
        let Some(stream) = stream.filter(|stream| {
            stream.subject == *runtime.subject
                && stream.scope == *runtime.scope
                && stream.fence == *runtime.fence
                && stream.reference() == reference
        }) else {
            return Err(StreamAttestationRefusal::NotAttested);
        };
        if current.bind_id != stream.bind_id || current.declaration != Some(&stream.accepted) {
            return Err(StreamAttestationRefusal::Stale);
        }
        Ok(())
    }
}
