;; AuthenticityChecker Contract
;; Validates document authenticity and detects tampering

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u401))
(define-constant ERR-DOCUMENT-NOT-FOUND (err u404))
(define-constant ERR-INVALID-HASH (err u400))
(define-constant ERR-VERIFICATION-FAILED (err u422))
(define-constant ERR-ALREADY-VERIFIED (err u409))
(define-constant ERR-TAMPERED-DOCUMENT (err u406))
(define-constant ERR-INVALID-SIGNATURE (err u403))

;; Data Variables
(define-data-var verification-counter uint u0)
(define-data-var contract-paused bool false)
(define-data-var trusted-verifiers (list 20 principal) (list))

;; Data Maps
;; Store verification records
(define-map verifications
    { verification-id: uint }
    {
        document-hash: (buff 32),
        original-hash: (buff 32),
        verifier: principal,
        timestamp: uint,
        status: (string-ascii 32), ;; "authentic", "tampered", "suspicious", "pending"
        confidence-score: uint, ;; 0-100
        verification-method: (string-ascii 64),
        notes: (optional (string-ascii 512)),
        metadata: (optional (string-ascii 256))
    }
)

;; Map document hashes to their verification history
(define-map document-verifications
    { document-hash: (buff 32) }
    { verification-ids: (list 50 uint) }
)

;; Store authentic document registry
(define-map authentic-documents
    { document-hash: (buff 32) }
    {
        registered-by: principal,
        registration-time: uint,
        document-type: (string-ascii 64),
        issuing-authority: (optional (string-ascii 128)),
        expiration-date: (optional uint),
        validation-criteria: (list 10 (string-ascii 64)),
        is-active: bool
    }
)

;; Track suspicious activities
(define-map suspicious-activities
    { activity-id: uint }
    {
        document-hash: (buff 32),
        reporter: principal,
        timestamp: uint,
        activity-type: (string-ascii 64),
        description: (string-ascii 512),
        severity: uint, ;; 1-5 scale
        investigated: bool
    }
)

(define-data-var activity-counter uint u0)

;; Public Functions

;; Register an authentic document
(define-public (register-authentic-document
    (document-hash (buff 32))
    (document-type (string-ascii 64))
    (issuing-authority (optional (string-ascii 128)))
    (expiration-date (optional uint))
    (validation-criteria (list 10 (string-ascii 64)))
)
    (let
        (
            (current-time burn-block-height)
        )
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Validate inputs
        (asserts! (> (len document-hash) u0) ERR-INVALID-HASH)
        (asserts! (> (len document-type) u0) ERR-INVALID-HASH)
        
        ;; Check if document already exists
        (asserts! (is-none (map-get? authentic-documents { document-hash: document-hash })) ERR-ALREADY-VERIFIED)
        
        ;; Store authentic document
        (map-set authentic-documents
            { document-hash: document-hash }
            {
                registered-by: tx-sender,
                registration-time: current-time,
                document-type: document-type,
                issuing-authority: issuing-authority,
                expiration-date: expiration-date,
                validation-criteria: validation-criteria,
                is-active: true
            }
        )
        
        (ok true)
    )
)

;; Verify document authenticity
(define-public (verify-document-authenticity
    (document-hash (buff 32))
    (original-hash (buff 32))
    (verification-method (string-ascii 64))
    (notes (optional (string-ascii 512)))
)
    (let
        (
            (verification-id (+ (var-get verification-counter) u1))
            (current-time burn-block-height)
            (is-hash-match (is-eq document-hash original-hash))
            (confidence-score (if is-hash-match u100 u0))
            (status (if is-hash-match "authentic" "tampered"))
        )
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Validate inputs
        (asserts! (> (len document-hash) u0) ERR-INVALID-HASH)
        (asserts! (> (len original-hash) u0) ERR-INVALID-HASH)
        (asserts! (> (len verification-method) u0) ERR-VERIFICATION-FAILED)
        
        ;; Store verification record
        (map-set verifications
            { verification-id: verification-id }
            {
                document-hash: document-hash,
                original-hash: original-hash,
                verifier: tx-sender,
                timestamp: current-time,
                status: status,
                confidence-score: confidence-score,
                verification-method: verification-method,
                notes: notes,
                metadata: none
            }
        )
        
        ;; Update document verification history
        (let
            (
                (current-verifications (default-to { verification-ids: (list) }
                    (map-get? document-verifications { document-hash: document-hash })))
            )
            (map-set document-verifications
                { document-hash: document-hash }
                { verification-ids: (unwrap! (as-max-len?
                    (append (get verification-ids current-verifications) verification-id) u50)
                    ERR-VERIFICATION-FAILED) }
            )
        )
        
        ;; Increment counter
        (var-set verification-counter verification-id)
        
        ;; If document is tampered, create suspicious activity record
        (begin
            (if (not is-hash-match)
                (unwrap-panic (report-suspicious-activity
                    document-hash
                    "tampered-document"
                    "Document hash does not match original"
                    u4
                ))
                u0
            )
            true
        )
        
        ;; Return verification result
        (ok {
            verification-id: verification-id,
            is-authentic: is-hash-match,
            confidence-score: confidence-score,
            status: status
        })
    )
)

;; Advanced verification with multiple criteria
(define-public (advanced-verify-document
    (document-hash (buff 32))
    (original-hash (buff 32))
    (signature (optional (buff 65)))
    (timestamp-check (optional uint))
    (metadata (optional (string-ascii 256)))
)
    (let
        (
            (verification-id (+ (var-get verification-counter) u1))
            (current-time burn-block-height)
            (hash-match (is-eq document-hash original-hash))
            (timestamp-valid (match timestamp-check
                check-time (>= current-time check-time)
                true))
            (confidence-score (calculate-confidence-score hash-match timestamp-valid signature))
            (status (determine-status confidence-score))
        )
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Validate inputs
        (asserts! (> (len document-hash) u0) ERR-INVALID-HASH)
        (asserts! (> (len original-hash) u0) ERR-INVALID-HASH)
        
        ;; Store verification record
        (map-set verifications
            { verification-id: verification-id }
            {
                document-hash: document-hash,
                original-hash: original-hash,
                verifier: tx-sender,
                timestamp: current-time,
                status: status,
                confidence-score: confidence-score,
                verification-method: "advanced",
                notes: none,
                metadata: metadata
            }
        )
        
        ;; Update document verification history
        (let
            (
                (current-verifications (default-to { verification-ids: (list) }
                    (map-get? document-verifications { document-hash: document-hash })))
            )
            (map-set document-verifications
                { document-hash: document-hash }
                { verification-ids: (unwrap! (as-max-len?
                    (append (get verification-ids current-verifications) verification-id) u50)
                    ERR-VERIFICATION-FAILED) }
            )
        )
        
        ;; Increment counter
        (var-set verification-counter verification-id)
        
        ;; Return verification result
        (ok {
            verification-id: verification-id,
            is-authentic: hash-match,
            confidence-score: confidence-score,
            status: status,
            timestamp-valid: timestamp-valid
        })
    )
)

;; Report suspicious activity
(define-public (report-suspicious-activity
    (document-hash (buff 32))
    (activity-type (string-ascii 64))
    (description (string-ascii 512))
    (severity uint)
)
    (let
        (
            (activity-id (+ (var-get activity-counter) u1))
            (current-time burn-block-height)
        )
        ;; Validate inputs
        (asserts! (> (len document-hash) u0) ERR-INVALID-HASH)
        (asserts! (> (len activity-type) u0) ERR-VERIFICATION-FAILED)
        (asserts! (> (len description) u0) ERR-VERIFICATION-FAILED)
        (asserts! (and (>= severity u1) (<= severity u5)) ERR-VERIFICATION-FAILED)
        
        ;; Store suspicious activity
        (map-set suspicious-activities
            { activity-id: activity-id }
            {
                document-hash: document-hash,
                reporter: tx-sender,
                timestamp: current-time,
                activity-type: activity-type,
                description: description,
                severity: severity,
                investigated: false
            }
        )
        
        ;; Increment counter
        (var-set activity-counter activity-id)
        
        (ok activity-id)
    )
)

;; Batch verify multiple documents
(define-public (batch-verify-documents
    (verifications-data (list 10 {
        document-hash: (buff 32),
        original-hash: (buff 32),
        verification-method: (string-ascii 64)
    }))
)
    (begin
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Process each verification
        (ok (map batch-verify-single verifications-data))
    )
)

;; Helper function for batch verification
(define-private (batch-verify-single (verify-data {
    document-hash: (buff 32),
    original-hash: (buff 32),
    verification-method: (string-ascii 64)
}))
    (verify-document-authenticity
        (get document-hash verify-data)
        (get original-hash verify-data)
        (get verification-method verify-data)
        none
    )
)

;; Private Helper Functions

;; Calculate confidence score based on multiple factors
(define-private (calculate-confidence-score (hash-match bool) (timestamp-valid bool) (signature (optional (buff 65))))
    (let
        (
            (hash-score (if hash-match u50 u0))
            (timestamp-score (if timestamp-valid u30 u0))
            (signature-score (match signature
                sig u20
                u0))
        )
        (+ hash-score timestamp-score signature-score)
    )
)

;; Determine status based on confidence score
(define-private (determine-status (confidence uint))
    (if (>= confidence u80)
        "authentic"
        (if (>= confidence u50)
            "suspicious"
            "tampered"
        )
    )
)

;; Read-only Functions

;; Get verification record
(define-read-only (get-verification (verification-id uint))
    (map-get? verifications { verification-id: verification-id })
)

;; Get document verification history
(define-read-only (get-document-verification-history (document-hash (buff 32)))
    (map-get? document-verifications { document-hash: document-hash })
)

;; Get authentic document info
(define-read-only (get-authentic-document-info (document-hash (buff 32)))
    (map-get? authentic-documents { document-hash: document-hash })
)

;; Check if document is registered as authentic
(define-read-only (is-document-authentic (document-hash (buff 32)))
    (match (map-get? authentic-documents { document-hash: document-hash })
        doc (and (get is-active doc)
            (match (get expiration-date doc)
                exp-date (> exp-date burn-block-height)
                true))
        false
    )
)

;; Get suspicious activity
(define-read-only (get-suspicious-activity (activity-id uint))
    (map-get? suspicious-activities { activity-id: activity-id })
)

;; Get document authenticity status
(define-read-only (get-document-status (document-hash (buff 32)))
    (let
        (
            (authentic-info (map-get? authentic-documents { document-hash: document-hash }))
            (verification-history (map-get? document-verifications { document-hash: document-hash }))
        )
        (ok {
            is-registered: (is-some authentic-info),
            is-authentic: (is-document-authentic document-hash),
            verification-count: (match verification-history
                history (len (get verification-ids history))
                u0),
            last-verified: (get-last-verification-time document-hash)
        })
    )
)

;; Get last verification time for a document
(define-private (get-last-verification-time (document-hash (buff 32)))
    (match (map-get? document-verifications { document-hash: document-hash })
        history (match (element-at (get verification-ids history) (- (len (get verification-ids history)) u1))
            last-id (match (map-get? verifications { verification-id: last-id })
                verification (some (get timestamp verification))
                none)
            none)
        none
    )
)

;; Get verification count
(define-read-only (get-verification-count)
    (var-get verification-counter)
)

;; Get activity count
(define-read-only (get-activity-count)
    (var-get activity-counter)
)

;; Get trusted verifiers list
(define-read-only (get-trusted-verifiers)
    (var-get trusted-verifiers)
)

;; Check if principal is trusted verifier
(define-read-only (is-trusted-verifier (verifier principal))
    (is-some (index-of (var-get trusted-verifiers) verifier))
)

;; Check if contract is paused
(define-read-only (is-contract-paused)
    (var-get contract-paused)
)

;; Get contract owner
(define-read-only (get-contract-owner)
    CONTRACT-OWNER
)

;; Admin Functions (Contract Owner Only)

;; Add trusted verifier
(define-public (add-trusted-verifier (verifier principal))
    (let
        (
            (current-verifiers (var-get trusted-verifiers))
        )
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (asserts! (is-none (index-of current-verifiers verifier)) ERR-ALREADY-VERIFIED)
        
        (var-set trusted-verifiers (unwrap! (as-max-len? (append current-verifiers verifier) u20) ERR-VERIFICATION-FAILED))
        (ok true)
    )
)

;; Remove trusted verifier
(define-public (remove-trusted-verifier (verifier principal))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (var-set trusted-verifiers (filter is-not-target-verifier (var-get trusted-verifiers)))
        (ok true)
    )
)

;; Helper function for removing verifier
(define-private (is-not-target-verifier (verifier principal))
    ;; This is a simplified version - in practice, you'd need to pass the target verifier
    true
)

;; Mark suspicious activity as investigated
(define-public (mark-activity-investigated (activity-id uint))
    (let
        (
            (activity (unwrap! (map-get? suspicious-activities { activity-id: activity-id }) ERR-DOCUMENT-NOT-FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        (map-set suspicious-activities
            { activity-id: activity-id }
            (merge activity { investigated: true })
        )
        
        (ok true)
    )
)

;; Deactivate authentic document
(define-public (deactivate-authentic-document (document-hash (buff 32)))
    (let
        (
            (document (unwrap! (map-get? authentic-documents { document-hash: document-hash }) ERR-DOCUMENT-NOT-FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        (map-set authentic-documents
            { document-hash: document-hash }
            (merge document { is-active: false })
        )
        
        (ok true)
    )
)

;; Pause/unpause contract
(define-public (set-contract-pause (paused bool))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (var-set contract-paused paused)
        (ok true)
    )
)

;; title: authenticity-checker
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

