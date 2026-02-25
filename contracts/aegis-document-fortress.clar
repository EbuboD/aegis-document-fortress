;; Aegis-Document-Fortress - Shield-like protection reference
(define-constant ERR_UNAUTHORIZED (err u400))
(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_INPUT (err u403))
(define-constant ERR_VALIDATION_FAILED (err u404))
(define-constant ERR_ACTION_DENIED (err u405))
(define-constant ERR_AUTH_FAILED (err u406))
(define-constant ERR_TAG_ERROR (err u407))
(define-constant ERR_INSUFFICIENT_RIGHTS (err u408))

(define-constant deployer-address tx-sender)

(define-data-var registry-counter uint u0)

(define-map archive-registry
  { registry-id: uint }
  {
    title-string: (string-ascii 64),
    controller-address: principal,
    content-size: uint,
    created-at-block: uint,
    summary-text: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

(define-map access-rights-map
  { registry-id: uint, accessor-address: principal }
  { has-access: bool }
)

(define-map usage-metrics-map
  { registry-id: uint, accessor-address: principal }
  {
    total-accesses: uint,
    first-access-block: uint,
    last-access-block: uint,
    consecutive-access-count: uint,
    max-hourly-accesses: uint
  }
)

(define-map ban-list-map
  { banned-address: principal }
  {
    is-banned: bool,
    ban-reason: (string-ascii 64),
    banned-at-block: uint
  }
)

(define-map time-based-access-map
  { registry-id: uint, accessor-address: principal }
  {
    has-access: bool,
    expires-at-block: uint,
    access-level: uint
  }
)

(define-map integrity-checkpoint-map
  { registry-id: uint, checkpoint-id: uint }
  {
    hash-value: (buff 32),
    validator-address: principal,
    validated-at-block: uint,
    status-label: (string-ascii 16)
  }
)

(define-map checkpoint-counter-map
  { registry-id: uint }
  { total-checkpoints: uint }
)

(define-map action-history-map
  { registry-id: uint, action-id: uint }
  {
    actor-address: principal,
    action-type: (string-ascii 32),
    action-block: uint,
    action-details: (string-ascii 64)
  }
)

(define-map action-counter-map
  { registry-id: uint }
  { total-actions: uint }
)

(define-map governance-vote-map
  { vote-id: uint }
  {
    target-registry: uint,
    proposer-address: principal,
    action-type: (string-ascii 32),
    target-address: (optional principal),
    required-votes: uint,
    current-votes: uint,
    deadline-block: uint,
    is-executed: bool
  }
)

(define-map vote-signature-map
  { vote-id: uint, signer-address: principal }
  { has-signed: bool }
)

(define-data-var vote-counter uint u0)

(define-public (create-integrity-checkpoint 
  (registry-id uint) 
  (hash-value (buff 32)) 
  (note-text (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
      (current-count (default-to u0 (get total-checkpoints (map-get? checkpoint-counter-map { registry-id: registry-id }))))
      (checkpoint-id (+ current-count u1))
      (has-permission (is-some (map-get? access-rights-map { registry-id: registry-id, accessor-address: tx-sender })))
      (is-controller (is-eq (get controller-address record-data) tx-sender))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (or has-permission is-controller) ERR_ACTION_DENIED)
    (asserts! (is-eq (len hash-value) u32) ERR_VALIDATION_FAILED)
    (asserts! (> (len note-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len note-text) u65) ERR_INVALID_INPUT)

    (map-set integrity-checkpoint-map
      { registry-id: registry-id, checkpoint-id: checkpoint-id }
      {
        hash-value: hash-value,
        validator-address: tx-sender,
        validated-at-block: block-height,
        status-label: "VERIFIED"
      }
    )

    (map-set checkpoint-counter-map
      { registry-id: registry-id }
      { total-checkpoints: checkpoint-id }
    )
    (ok checkpoint-id)
  )
)

(define-public (track-usage-event (registry-id uint) (event-type (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
      (current-metrics (default-to 
        { total-accesses: u0, first-access-block: block-height, last-access-block: block-height, consecutive-access-count: u0, max-hourly-accesses: u0 }
        (map-get? usage-metrics-map { registry-id: registry-id, accessor-address: tx-sender })
      ))
      (block-gap (- block-height (get last-access-block current-metrics)))
      (is-consecutive (< block-gap u10))
      (new-consecutive-count (if is-consecutive (+ (get consecutive-access-count current-metrics) u1) u1))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (> (len event-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len event-type) u33) ERR_INVALID_INPUT)

    (asserts! (not (default-to false (get is-banned (map-get? ban-list-map { banned-address: tx-sender })))) ERR_ACTION_DENIED)

    (map-set usage-metrics-map
      { registry-id: registry-id, accessor-address: tx-sender }
      {
        total-accesses: (+ (get total-accesses current-metrics) u1),
        first-access-block: (get first-access-block current-metrics),
        last-access-block: block-height,
        consecutive-access-count: new-consecutive-count,
        max-hourly-accesses: (if (> new-consecutive-count (get max-hourly-accesses current-metrics)) 
                             new-consecutive-count 
                             (get max-hourly-accesses current-metrics))
      }
    )

    (if (> new-consecutive-count u50)
      (map-set ban-list-map
        { banned-address: tx-sender }
        {
          is-banned: true,
          ban-reason: "Suspicious access pattern detected",
          banned-at-block: block-height
        }
      )
      true
    )

    (ok (+ (get total-accesses current-metrics) u1))
  )
)

(define-public (grant-temporary-access 
  (registry-id uint) 
  (recipient-address principal) 
  (block-duration uint) 
  (access-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
      (expiry-block (+ block-height block-duration))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller-address record-data) tx-sender) ERR_ACTION_DENIED)
    (asserts! (> block-duration u0) ERR_VALIDATION_FAILED)
    (asserts! (<= block-duration u1000000) ERR_VALIDATION_FAILED)
    (asserts! (>= access-level u1) ERR_VALIDATION_FAILED)
    (asserts! (<= access-level u5) ERR_VALIDATION_FAILED)
    (ok expiry-block)
  )
)

(define-public (log-action-event 
  (registry-id uint) 
  (action-type (string-ascii 32)) 
  (action-details (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
      (current-count (default-to u0 (get total-actions (map-get? action-counter-map { registry-id: registry-id }))))
      (action-id (+ current-count u1))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len action-type) u33) ERR_INVALID_INPUT)
    (asserts! (> (len action-details) u0) ERR_INVALID_INPUT)
    (asserts! (< (len action-details) u65) ERR_INVALID_INPUT)

    (map-set action-history-map
      { registry-id: registry-id, action-id: action-id }
      {
        actor-address: tx-sender,
        action-type: action-type,
        action-block: block-height,
        action-details: action-details
      }
    )

    (map-set action-counter-map
      { registry-id: registry-id }
      { total-actions: action-id }
    )

    (ok action-id)
  )
)

(define-private (grant-single-access (recipient-address principal) (registry-id uint))
  (begin
    (map-set access-rights-map
      { registry-id: registry-id, accessor-address: recipient-address }
      { has-access: true }
    )
    registry-id
  )
)

(define-public (grant-bulk-access (registry-id uint) (recipient-list (list 20 principal)))
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller-address record-data) tx-sender) ERR_ACTION_DENIED)
    (asserts! (> (len recipient-list) u0) ERR_VALIDATION_FAILED)
    (asserts! (<= (len recipient-list) u20) ERR_VALIDATION_FAILED)

    (fold grant-single-access recipient-list registry-id)
    (ok (len recipient-list))
  )
)


(define-private (validate-tag-format (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

(define-private (validate-tag-list (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter validate-tag-format tag-collection)) (len tag-collection))
  )
)

(define-private (check-registry-exists (registry-id uint))
  (is-some (map-get? archive-registry { registry-id: registry-id }))
)

(define-private (verify-controller (registry-id uint) (controller-address principal))
  (match (map-get? archive-registry { registry-id: registry-id })
    record-data (is-eq (get controller-address record-data) controller-address)
    false
  )
)

(define-private (get-content-size (registry-id uint))
  (default-to u0
    (get content-size
      (map-get? archive-registry { registry-id: registry-id })
    )
  )
)

(define-public (create-new-registry 
  (title-string (string-ascii 64))
  (content-size uint)
  (summary-text (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (registry-id (+ (var-get registry-counter) u1))
    )
    (asserts! (> (len title-string) u0) ERR_INVALID_INPUT)
    (asserts! (< (len title-string) u65) ERR_INVALID_INPUT)
    (asserts! (> content-size u0) ERR_VALIDATION_FAILED)
    (asserts! (< content-size u1000000000) ERR_VALIDATION_FAILED)
    (asserts! (> (len summary-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len summary-text) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tag-list classification-tags) ERR_TAG_ERROR)

    (map-insert archive-registry
      { registry-id: registry-id }
      {
        title-string: title-string,
        controller-address: tx-sender,
        content-size: content-size,
        created-at-block: block-height,
        summary-text: summary-text,
        classification-tags: classification-tags
      }
    )

    (map-insert access-rights-map
      { registry-id: registry-id, accessor-address: tx-sender }
      { has-access: true }
    )

    (var-set registry-counter registry-id)
    (ok registry-id)
  )
)

(define-public (transfer-control (registry-id uint) (new-controller principal))
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller-address record-data) tx-sender) ERR_ACTION_DENIED)

    (map-set archive-registry
      { registry-id: registry-id }
      (merge record-data { controller-address: new-controller })
    )
    (ok true)
  )
)

(define-public (update-registry-data 
  (registry-id uint)
  (new-title (string-ascii 64))
  (new-size uint)
  (new-summary (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: registry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-registry-exists registry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller-address record-data) tx-sender) ERR_ACTION_DENIED)
    (asserts! (> (len new-title) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-title) u65) ERR_INVALID_INPUT)
    (asserts! (> new-size u0) ERR_VALIDATION_FAILED)
    (asserts! (< new-size u1000000000) ERR_VALIDATION_FAILED)
    (asserts! (> (len new-summary) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-summary) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tag-list new-tags) ERR_TAG_ERROR)

    (map-set archive-registry
      { registry-id: registry-id }
      (merge record-data { 
        title-string: new-title, 
        content-size: new-size, 
        summary-text: new-summary, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)


(define-public (initiate-governance-vote 
  (target-registry uint) 
  (action-type (string-ascii 32)) 
  (target-address (optional principal)) 
  (required-votes uint)
)
  (let
    (
      (record-data (unwrap! (map-get? archive-registry { registry-id: target-registry }) ERR_NOT_FOUND))
      (vote-id (+ (var-get vote-counter) u1))
      (deadline-block (+ block-height u1440))
    )
    (asserts! (check-registry-exists target-registry) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller-address record-data) tx-sender) ERR_ACTION_DENIED)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len action-type) u33) ERR_INVALID_INPUT)
    (asserts! (>= required-votes u2) ERR_VALIDATION_FAILED)
    (asserts! (<= required-votes u10) ERR_VALIDATION_FAILED)

    (map-set vote-signature-map
      { vote-id: vote-id, signer-address: tx-sender }
      { has-signed: true }
    )

    (var-set vote-counter vote-id)
    (ok vote-id)
  )
)

