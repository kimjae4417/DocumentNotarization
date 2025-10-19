;; NotaryValidator Contract
;; Verifies notary credentials and manages digital notarization

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u401))
(define-constant ERR-NOTARY-EXISTS (err u409))
(define-constant ERR-NOTARY-NOT-FOUND (err u404))
(define-constant ERR-INVALID-CREDENTIALS (err u400))
(define-constant ERR-NOTARY-SUSPENDED (err u403))
(define-constant ERR-INVALID-JURISDICTION (err u422))
(define-constant ERR-EXPIRED-LICENSE (err u410))

;; Data Variables
(define-data-var notary-counter uint u0)
(define-data-var min-notarization-fee uint u100)
(define-data-var contract-paused bool false)

;; Data Maps
;; Store notary information
(define-map notaries
    { notary-id: uint }
    {
        principal: principal,
        name: (string-ascii 128),
        license-number: (string-ascii 64),
        jurisdiction: (string-ascii 64),
        expiration-date: uint,
        commission-start: uint,
        status: (string-ascii 32), ;; "active", "suspended", "expired"
        total-notarizations: uint,
        fee-per-notarization: uint,
        contact-info: (optional (string-ascii 256)),
        specializations: (list 10 (string-ascii 64))
    }
)

;; Map principal to notary ID
(define-map principal-to-notary
    { principal: principal }
    { notary-id: uint }
)

;; Map license numbers to notary IDs
(define-map license-to-notary
    { license-number: (string-ascii 64) }
    { notary-id: uint }
)

;; Store notarization records
(define-map notarizations
    { notarization-id: uint }
    {
        notary-id: uint,
        document-hash: (buff 32),
        client: principal,
        timestamp: uint,
        fee-paid: uint,
        status: (string-ascii 32), ;; "pending", "completed", "rejected"
        notes: (optional (string-ascii 512)),
        verification-code: (string-ascii 32)
    }
)

;; Track notarization counter
(define-data-var notarization-counter uint u0)

;; Public Functions

;; Register a new notary
(define-public (register-notary
    (name (string-ascii 128))
    (license-number (string-ascii 64))
    (jurisdiction (string-ascii 64))
    (expiration-date uint)
    (fee-per-notarization uint)
    (contact-info (optional (string-ascii 256)))
    (specializations (list 10 (string-ascii 64)))
)
    (let
        (
            (notary-id (+ (var-get notary-counter) u1))
            (current-time burn-block-height)
        )
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Validate inputs
        (asserts! (> (len name) u0) ERR-INVALID-CREDENTIALS)
        (asserts! (> (len license-number) u0) ERR-INVALID-CREDENTIALS)
        (asserts! (> (len jurisdiction) u0) ERR-INVALID-JURISDICTION)
        (asserts! (> expiration-date current-time) ERR-EXPIRED-LICENSE)
        (asserts! (>= fee-per-notarization (var-get min-notarization-fee)) ERR-INVALID-CREDENTIALS)
        
        ;; Check if notary already exists
        (asserts! (is-none (map-get? principal-to-notary { principal: tx-sender })) ERR-NOTARY-EXISTS)
        (asserts! (is-none (map-get? license-to-notary { license-number: license-number })) ERR-NOTARY-EXISTS)
        
        ;; Store notary information
        (map-set notaries
            { notary-id: notary-id }
            {
                principal: tx-sender,
                name: name,
                license-number: license-number,
                jurisdiction: jurisdiction,
                expiration-date: expiration-date,
                commission-start: current-time,
                status: "active",
                total-notarizations: u0,
                fee-per-notarization: fee-per-notarization,
                contact-info: contact-info,
                specializations: specializations
            }
        )
        
        ;; Store mappings
        (map-set principal-to-notary
            { principal: tx-sender }
            { notary-id: notary-id }
        )
        
        (map-set license-to-notary
            { license-number: license-number }
            { notary-id: notary-id }
        )
        
        ;; Increment counter
        (var-set notary-counter notary-id)
        
        ;; Return notary ID
        (ok notary-id)
    )
)

;; Request notarization
(define-public (request-notarization
    (notary-id uint)
    (document-hash (buff 32))
    (notes (optional (string-ascii 512)))
)
    (let
        (
            (notarization-id (+ (var-get notarization-counter) u1))
            (current-time burn-block-height)
            (notary (unwrap! (map-get? notaries { notary-id: notary-id }) ERR-NOTARY-NOT-FOUND))
            (verification-code "temp-verification-code")
        )
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Validate notary status
        (asserts! (is-eq (get status notary) "active") ERR-NOTARY-SUSPENDED)
        (asserts! (> (get expiration-date notary) current-time) ERR-EXPIRED-LICENSE)
        
        ;; Validate document hash
        (asserts! (> (len document-hash) u0) ERR-INVALID-CREDENTIALS)
        
        ;; Store notarization request
        (map-set notarizations
            { notarization-id: notarization-id }
            {
                notary-id: notary-id,
                document-hash: document-hash,
                client: tx-sender,
                timestamp: current-time,
                fee-paid: (get fee-per-notarization notary),
                status: "pending",
                notes: notes,
                verification-code: verification-code
            }
        )
        
        ;; Increment counter
        (var-set notarization-counter notarization-id)
        
        ;; Return notarization ID and verification code
        (ok { notarization-id: notarization-id, verification-code: verification-code })
    )
)

;; Complete notarization (only by assigned notary)
(define-public (complete-notarization
    (notarization-id uint)
    (approved bool)
    (notes (optional (string-ascii 512)))
)
    (let
        (
            (notarization (unwrap! (map-get? notarizations { notarization-id: notarization-id }) ERR-NOTARY-NOT-FOUND))
            (notary-info (unwrap! (map-get? principal-to-notary { principal: tx-sender }) ERR-NOT-AUTHORIZED))
            (notary (unwrap! (map-get? notaries { notary-id: (get notary-id notary-info) }) ERR-NOTARY-NOT-FOUND))
        )
        ;; Check authorization
        (asserts! (is-eq (get notary-id notarization) (get notary-id notary-info)) ERR-NOT-AUTHORIZED)
        
        ;; Check notary status
        (asserts! (is-eq (get status notary) "active") ERR-NOTARY-SUSPENDED)
        
        ;; Check if notarization is still pending
        (asserts! (is-eq (get status notarization) "pending") ERR-INVALID-CREDENTIALS)
        
        ;; Update notarization status
        (map-set notarizations
            { notarization-id: notarization-id }
            (merge notarization {
                status: (if approved "completed" "rejected"),
                notes: notes
            })
        )
        
        ;; Update notary's total notarizations count
        (if approved
            (map-set notaries
                { notary-id: (get notary-id notary-info) }
                (merge notary { total-notarizations: (+ (get total-notarizations notary) u1) })
            )
            true
        )
        
        (ok approved)
    )
)

;; Update notary status (only contract owner)
(define-public (update-notary-status (notary-id uint) (new-status (string-ascii 32)))
    (let
        (
            (notary (unwrap! (map-get? notaries { notary-id: notary-id }) ERR-NOTARY-NOT-FOUND))
        )
        ;; Check authorization
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        ;; Update notary status
        (map-set notaries
            { notary-id: notary-id }
            (merge notary { status: new-status })
        )
        
        (ok true)
    )
)

;; Update notary fee
(define-public (update-notary-fee (fee-per-notarization uint))
    (let
        (
            (notary-info (unwrap! (map-get? principal-to-notary { principal: tx-sender }) ERR-NOT-AUTHORIZED))
            (notary (unwrap! (map-get? notaries { notary-id: (get notary-id notary-info) }) ERR-NOTARY-NOT-FOUND))
        )
        ;; Check minimum fee
        (asserts! (>= fee-per-notarization (var-get min-notarization-fee)) ERR-INVALID-CREDENTIALS)
        
        ;; Update fee
        (map-set notaries
            { notary-id: (get notary-id notary-info) }
            (merge notary { fee-per-notarization: fee-per-notarization })
        )
        
        (ok true)
    )
)

;; Read-only Functions

;; Get notary by ID
(define-read-only (get-notary (notary-id uint))
    (map-get? notaries { notary-id: notary-id })
)

;; Get notary by principal
(define-read-only (get-notary-by-principal (notary-principal principal))
    (match (map-get? principal-to-notary { principal: notary-principal })
        notary-info (map-get? notaries { notary-id: (get notary-id notary-info) })
        none
    )
)

;; Get notary by license
(define-read-only (get-notary-by-license (license-number (string-ascii 64)))
    (match (map-get? license-to-notary { license-number: license-number })
        notary-info (map-get? notaries { notary-id: (get notary-id notary-info) })
        none
    )
)

;; Get notarization record
(define-read-only (get-notarization (notarization-id uint))
    (map-get? notarizations { notarization-id: notarization-id })
)

;; Validate notary credentials
(define-read-only (validate-notary (notary-id uint))
    (match (map-get? notaries { notary-id: notary-id })
        notary (ok {
            is-valid: (and 
                (is-eq (get status notary) "active")
                (> (get expiration-date notary) burn-block-height)
            ),
            status: (get status notary),
            expires-at: (get expiration-date notary),
            jurisdiction: (get jurisdiction notary)
        })
        ERR-NOTARY-NOT-FOUND
    )
)

;; Check if principal is authorized notary
(define-read-only (is-authorized-notary (notary-principal principal))
    (match (get-notary-by-principal notary-principal)
        notary (and
            (is-eq (get status notary) "active")
            (> (get expiration-date notary) burn-block-height)
        )
        false
    )
)

;; Get notary count
(define-read-only (get-notary-count)
    (var-get notary-counter)
)

;; Get notarization count
(define-read-only (get-notarization-count)
    (var-get notarization-counter)
)

;; Get minimum notarization fee
(define-read-only (get-min-notarization-fee)
    (var-get min-notarization-fee)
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

;; Set minimum notarization fee
(define-public (set-min-notarization-fee (new-fee uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (var-set min-notarization-fee new-fee)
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

;; Emergency function to extend notary license (admin only)
(define-public (admin-extend-license (notary-id uint) (new-expiration uint))
    (let
        (
            (notary (unwrap! (map-get? notaries { notary-id: notary-id }) ERR-NOTARY-NOT-FOUND))
        )
        ;; Check authorization
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        ;; Update expiration date
        (map-set notaries
            { notary-id: notary-id }
            (merge notary { expiration-date: new-expiration })
        )
        
        (ok true)
    )
)

;; title: notary-validator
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

