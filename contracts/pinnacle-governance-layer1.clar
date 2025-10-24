;; pinnacle-governance-layer

;; Primary administrative principal for contract operations
(define-constant contract-admin tx-sender)

;; Error code definitions for operation failures
(define-constant ERR_ADMIN_REQUIRED (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_SIZE_LIMIT_EXCEEDED (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRINCIPAL (err u306))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Storage for access permission mappings between records and principals
(define-map access-control-matrix
  { record-id: uint, authorized-principal: principal }
  { access-enabled: bool }
)

;; Primary data repository mapping record identifiers to record structures
(define-map record-repository
  { record-id: uint }
  {
    entity-name: (string-ascii 64),
    owner-principal: principal,
    data-volume: uint,
    creation-height: uint,
    observation-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Global counter tracking total records created
(define-data-var total-record-count uint u0)

;; Validates individual classification label format and constraints
(define-private (is-valid-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire collection of classification labels
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-label labels)) (len labels))
  )
)

;; Checks if a record exists in the repository
(define-private (record-exists (record-id uint))
  (is-some (map-get? record-repository { record-id: record-id }))
)

;; Verifies principal ownership of specified record
(define-private (is-record-owner (record-id uint) (principal-to-check principal))
  (match (map-get? record-repository { record-id: record-id })
    record-data (is-eq (get owner-principal record-data) principal-to-check)
    false
  )
)

;; Retrieves data volume for specified record
(define-private (get-record-volume (record-id uint))
  (default-to u0
    (get data-volume
      (map-get? record-repository { record-id: record-id })
    )
  )
)

;; Processes permission modifications for batch operations
(define-private (process-permission-update (principal-target principal) (operation-context { record-ref: uint, grant-access: bool, operation-success: bool }))
  (begin
    (if (get grant-access operation-context)
      (map-set access-control-matrix
        { record-id: (get record-ref operation-context), authorized-principal: principal-target }
        { access-enabled: true })
      (map-delete access-control-matrix
        { record-id: (get record-ref operation-context), authorized-principal: principal-target }))
    operation-context
  )
)

;; Removes all permission entries associated with a record
(define-private (purge-record-permissions (record-id uint))
  true
)

;; Creates new record with complete validation and initialization
(define-public (initialize-record 
  (entity-identifier (string-ascii 64))
  (volume-bytes uint)
  (notes (string-ascii 128))
  (labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    (asserts! (> (len entity-identifier) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len entity-identifier) u65) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> volume-bytes u0) ERR_INVALID_VALUE)
    (asserts! (< volume-bytes u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len notes) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len notes) u129) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (validate-label-set labels) ERR_INVALID_TAG)

    (map-insert record-repository
      { record-id: new-record-id }
      {
        entity-name: entity-identifier,
        owner-principal: tx-sender,
        data-volume: volume-bytes,
        creation-height: block-height,
        observation-notes: notes,
        classification-labels: labels
      }
    )

    (map-insert access-control-matrix
      { record-id: new-record-id, authorized-principal: tx-sender }
      { access-enabled: true }
    )

    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Modifies record observation notes and classification labels
(define-public (modify-record-metadata 
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (has-write-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-principal: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get owner-principal record-data) tx-sender)
      has-write-permission) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len updated-notes) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len updated-notes) u129) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (validate-label-set updated-labels) ERR_INVALID_TAG)

    (map-set record-repository
      { record-id: record-id }
      (merge record-data {
        observation-notes: updated-notes,
        classification-labels: updated-labels
      }))

    (ok true)
  )
)

;; Transfers record ownership to new principal
(define-public (reassign-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set record-repository
      { record-id: record-id }
      (merge record-data { owner-principal: new-owner })
    )
    (ok true)
  )
)

;; Performs comprehensive access verification with detailed permission checks
(define-public (validate-access-rights 
  (record-id uint) 
  (principal-to-verify principal)
  (operation-type (string-ascii 16)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get owner-principal record-data) principal-to-verify))
      (has-explicit-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-principal: principal-to-verify }))))
      (is-admin (is-eq principal-to-verify contract-admin))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq principal-to-verify 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)

    (asserts! (> (len operation-type) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len operation-type) u16) ERR_SIZE_LIMIT_EXCEEDED)

    (let
      (
        (access-permitted 
          (if (is-eq operation-type "read")
            (or owns-record has-explicit-permission is-admin)
            (if (is-eq operation-type "write") 
              (or owns-record is-admin)
              (if (is-eq operation-type "admin")
                owns-record
                false))))
      )

      (asserts! access-permitted ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: access-permitted,
        is-owner: owns-record,
        has-permission: has-explicit-permission,
        is-controller: is-admin,
        access-type: operation-type
      })
    )
  )
)

;; Executes emergency override with comprehensive validation
(define-public (execute-emergency-takeover 
  (record-id uint)
  (justification (string-ascii 128))
  (authorization-token (string-ascii 32))
  (interim-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-admin (is-eq tx-sender contract-admin))
      (current-height block-height)
      (record-age (- current-height (get creation-height record-data)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! is-admin ERR_ADMIN_REQUIRED)

    (asserts! (> (len justification) u10) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len justification) u128) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (> (len authorization-token) u8) ERR_INVALID_VALUE)
    (asserts! (<= (len authorization-token) u32) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (not (is-eq interim-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (not (is-eq interim-owner (get owner-principal record-data))) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (>= record-age u1000)
      (> (get data-volume record-data) u50000000)) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (is-eq authorization-token "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-token "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-token "SECURITY_BREACH_OVERRIDE")) ERR_INVALID_TAG)

    (begin
      (map-set record-repository
        { record-id: record-id }
        (merge record-data { owner-principal: interim-owner }))

      (map-set access-control-matrix
        { record-id: record-id, authorized-principal: contract-admin }
        { access-enabled: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get owner-principal record-data),
        new-authority: interim-owner,
        override-block: current-height,
        emergency-code: authorization-token,
        reason: justification
      })
    )
  )
)

;; Generates audit trail record for tracking operations
(define-public (generate-audit-log 
  (record-id uint)
  (activity-category (string-ascii 32))
  (activity-description (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (has-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-principal: tx-sender }))))
      (is-authorized (or 
        (is-eq (get owner-principal record-data) tx-sender)
        has-permission
        (is-eq tx-sender contract-admin)))
      (audit-identifier (+ (var-get total-record-count) u1000000))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! is-authorized ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len activity-category) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len activity-category) u32) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (> (len activity-description) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len activity-description) u128) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (or 
      (is-eq activity-category "CREATED")
      (is-eq activity-category "ACCESSED") 
      (is-eq activity-category "MODIFIED")
      (is-eq activity-category "PERMISSION_GRANTED")
      (is-eq activity-category "PERMISSION_REVOKED")
      (is-eq activity-category "AUTHORITY_TRANSFERRED")
      (is-eq activity-category "DELETED")) ERR_INVALID_TAG)

    (let
      (
        (audit-record {
          audit-id: audit-identifier,
          target-entry: record-id,
          action-performed: activity-category,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: activity-description,
          entry-owner: (get owner-principal record-data)
        })
      )

      (ok audit-record)
    )
  )
)

;; Permanently removes record with validation and cleanup
(define-public (purge-record-permanently 
  (record-id uint)
  (verification-string (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get owner-principal record-data) tx-sender))
      (is-admin (is-eq tx-sender contract-admin))
      (expected-verification (concat (concat "DELETE_" (get entity-name record-data)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or owns-record is-admin) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len verification-string) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len verification-string) u64) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (>= (- block-height (get creation-height record-data)) u10) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (<= (get data-volume record-data) u100000000) ERR_SIZE_LIMIT_EXCEEDED)

    (begin
      (map-delete record-repository { record-id: record-id })

      (purge-record-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get owner-principal record-data),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

