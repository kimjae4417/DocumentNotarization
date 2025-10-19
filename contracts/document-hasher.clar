;; DocumentHasher Contract
;; Creates cryptographic hashes of documents for immutable timestamping

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u401))
(define-constant ERR-DOCUMENT-EXISTS (err u409))
(define-constant ERR-DOCUMENT-NOT-FOUND (err u404))
(define-constant ERR-INVALID-HASH (err u400))
(define-constant ERR-INVALID-METADATA (err u422))

;; Data Variables
(define-data-var document-counter uint u0)
(define-data-var contract-paused bool false)

;; Data Maps
;; Store document hashes with metadata
(define-map documents 
    { document-id: uint }
    {
        hash: (buff 32),
        owner: principal,
        timestamp: uint,
        title: (string-ascii 128),
        description: (optional (string-ascii 256)),
        file-type: (string-ascii 32),
        file-size: uint,
        verified: bool,
        notarized: bool
    }
)

;; Map document hashes to document IDs for reverse lookup
(define-map hash-to-id 
    { hash: (buff 32) }
    { document-id: uint }
)

;; Map principals to their document lists
(define-map owner-documents 
    { owner: principal }
    { document-ids: (list 1000 uint) }
)

;; Public Functions

;; Hash a new document
(define-public (hash-document 
    (hash (buff 32))
    (title (string-ascii 128))
    (description (optional (string-ascii 256)))
    (file-type (string-ascii 32))
    (file-size uint)
)
    (let 
        (
            (document-id (+ (var-get document-counter) u1))
            (current-time burn-block-height)
        )
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Validate inputs
        (asserts! (> (len hash) u0) ERR-INVALID-HASH)
        (asserts! (> (len title) u0) ERR-INVALID-METADATA)
        (asserts! (> (len file-type) u0) ERR-INVALID-METADATA)
        (asserts! (> file-size u0) ERR-INVALID-METADATA)
        
        ;; Check if document hash already exists
        (asserts! (is-none (map-get? hash-to-id { hash: hash })) ERR-DOCUMENT-EXISTS)
        
        ;; Store document
        (map-set documents 
            { document-id: document-id }
            {
                hash: hash,
                owner: tx-sender,
                timestamp: current-time,
                title: title,
                description: description,
                file-type: file-type,
                file-size: file-size,
                verified: false,
                notarized: false
            }
        )
        
        ;; Store reverse mapping
        (map-set hash-to-id 
            { hash: hash }
            { document-id: document-id }
        )
        
        ;; Update owner's document list
        (let 
            (
                (current-docs (default-to { document-ids: (list) } 
                    (map-get? owner-documents { owner: tx-sender })))
            )
            (map-set owner-documents 
                { owner: tx-sender }
                { document-ids: (unwrap! (as-max-len? 
                    (append (get document-ids current-docs) document-id) u1000) 
                    ERR-INVALID-METADATA) }
            )
        )
        
        ;; Increment counter
        (var-set document-counter document-id)
        
        ;; Return document ID
        (ok document-id)
    )
)

;; Verify document by comparing hash
(define-public (verify-document-hash (document-id uint) (provided-hash (buff 32)))
    (let 
        (
            (document (unwrap! (map-get? documents { document-id: document-id }) ERR-DOCUMENT-NOT-FOUND))
        )
        ;; Compare hashes
        (ok (is-eq (get hash document) provided-hash))
    )
)

;; Update document verification status (only owner or contract owner)
(define-public (update-verification-status (document-id uint) (verified bool))
    (let 
        (
            (document (unwrap! (map-get? documents { document-id: document-id }) ERR-DOCUMENT-NOT-FOUND))
        )
        ;; Check authorization
        (asserts! (or (is-eq tx-sender (get owner document)) 
                     (is-eq tx-sender CONTRACT-OWNER)) ERR-NOT-AUTHORIZED)
        
        ;; Update document
        (map-set documents 
            { document-id: document-id }
            (merge document { verified: verified })
        )
        
        (ok true)
    )
)

;; Update notarization status (only contract owner or authorized notary)
(define-public (update-notarization-status (document-id uint) (notarized bool))
    (let 
        (
            (document (unwrap! (map-get? documents { document-id: document-id }) ERR-DOCUMENT-NOT-FOUND))
        )
        ;; For now, only contract owner can update notarization
        ;; In production, this would check against notary registry
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        ;; Update document
        (map-set documents 
            { document-id: document-id }
            (merge document { notarized: notarized })
        )
        
        (ok true)
    )
)

;; Batch hash multiple documents
(define-public (batch-hash-documents 
    (documents-data (list 10 {
        hash: (buff 32),
        title: (string-ascii 128),
        description: (optional (string-ascii 256)),
        file-type: (string-ascii 32),
        file-size: uint
    }))
)
    (begin
        ;; Check if contract is paused
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        
        ;; Process each document
        (ok (map batch-process-document documents-data))
    )
)

;; Helper function for batch processing
(define-private (batch-process-document (doc-data {
    hash: (buff 32),
    title: (string-ascii 128),
    description: (optional (string-ascii 256)),
    file-type: (string-ascii 32),
    file-size: uint
}))
    (hash-document 
        (get hash doc-data)
        (get title doc-data)
        (get description doc-data)
        (get file-type doc-data)
        (get file-size doc-data)
    )
)

;; Read-only Functions

;; Get document by ID
(define-read-only (get-document (document-id uint))
    (map-get? documents { document-id: document-id })
)

;; Get document ID by hash
(define-read-only (get-document-id-by-hash (hash (buff 32)))
    (map-get? hash-to-id { hash: hash })
)

;; Get documents owned by principal
(define-read-only (get-owner-documents (owner principal))
    (map-get? owner-documents { owner: owner })
)

;; Get document count
(define-read-only (get-document-count)
    (var-get document-counter)
)

;; Check if document exists
(define-read-only (document-exists (document-id uint))
    (is-some (map-get? documents { document-id: document-id }))
)

;; Check if hash exists
(define-read-only (hash-exists (hash (buff 32)))
    (is-some (map-get? hash-to-id { hash: hash }))
)

;; Get document verification status
(define-read-only (get-verification-status (document-id uint))
    (match (map-get? documents { document-id: document-id })
        document (ok { 
            verified: (get verified document),
            notarized: (get notarized document)
        })
        ERR-DOCUMENT-NOT-FOUND
    )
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

;; Pause/unpause contract
(define-public (set-contract-pause (paused bool))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (var-set contract-paused paused)
        (ok true)
    )
)

;; Emergency function to update document metadata (admin only)
(define-public (admin-update-document 
    (document-id uint)
    (title (string-ascii 128))
    (description (optional (string-ascii 256)))
)
    (let 
        (
            (document (unwrap! (map-get? documents { document-id: document-id }) ERR-DOCUMENT-NOT-FOUND))
        )
        ;; Check authorization
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        ;; Update document metadata only
        (map-set documents 
            { document-id: document-id }
            (merge document { 
                title: title,
                description: description
            })
        )
        
        (ok true)
    )
)

;; title: document-hasher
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

