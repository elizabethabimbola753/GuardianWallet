;; title: Social Recovery Wallet
;; version:
;; summary:
;; description: A wallet system that allows recovery of access through trusted guardians
;; using threshold signatures for recovery approval

;; Define the fungible token trait
(define-trait ft-trait
  (
    (transfer (uint principal principal (optional (buff 34))) (response bool uint))
    (get-name () (response (string-ascii 32) uint))
    (get-symbol () (response (string-ascii 32) uint))
    (get-decimals () (response uint uint))
    (get-balance (principal) (response uint uint))
    (get-total-supply () (response uint uint))
    (get-token-uri () (response (optional (string-utf8 256)) uint))
  )
)

;; Constants
(define-constant ERR_UNAUTHORIZED (err u1000))
(define-constant ERR_INVALID_GUARDIAN (err u1001))
(define-constant ERR_GUARDIAN_EXISTS (err u1002))
(define-constant ERR_INSUFFICIENT_GUARDIANS (err u1003))
(define-constant ERR_NO_ACTIVE_RECOVERY (err u1004))
(define-constant ERR_ALREADY_APPROVED (err u1005))
(define-constant ERR_THRESHOLD_NOT_MET (err u1006))
(define-constant ERR_EXPIRED_REQUEST (err u1007))
(define-constant ERR_WAITING_PERIOD (err u1008))
(define-constant ERR_INVALID_THRESHOLD (err u1009))
(define-constant ERR_RECOVERY_NOT_ACTIVE (err u1010))
(define-constant ERR_RECOVERY_COMPLETED (err u1011))
(define-constant ERR_ALREADY_VOTED (err u1012))

;; Data Maps
(define-map wallet-owners (buff 20) bool)
(define-map guardians (buff 20) bool)
(define-map recovery-votes {recovery-id: uint, guardian: (buff 20)} bool)
(define-map recovery-status {recovery-id: uint} 
  {
    initiator: (buff 20),
    proposed-owner: (buff 20),
    vote-count: uint,
    threshold: uint,
    active: bool,
    completed: bool
  }
)

;; Data Variables
(define-data-var owner (buff 20) 0x)
(define-data-var guardian-threshold uint u0)
(define-data-var guardian-count uint u0)
(define-data-var recovery-nonce uint u0)

;; Helper function to convert principal to buff 20
(define-private (principal-to-buff (p principal))
  (unwrap-panic (principal-destruct? p)))

;; Initialize wallet
(define-public (initialize (new-owner principal) (threshold uint))
  (let ((owner-buff (get hash-bytes (principal-to-buff new-owner))))
    (asserts! (is-eq (var-get owner) 0x) ERR_UNAUTHORIZED)
    (var-set owner owner-buff)
    (var-set guardian-threshold threshold)
    (map-set wallet-owners owner-buff true)
    (ok true)))

;; Only owner can call
(define-private (check-owner)
  (let ((sender-buff (get hash-bytes (principal-to-buff tx-sender))))
    (ok (asserts! (default-to false (map-get? wallet-owners sender-buff)) ERR_UNAUTHORIZED))))

;; Add a guardian
(define-public (add-guardian (guardian principal))
  (let ((guardian-buff (get hash-bytes (principal-to-buff guardian))))
    (try! (check-owner))
    (asserts! (not (default-to false (map-get? guardians guardian-buff))) ERR_UNAUTHORIZED)
    (map-set guardians guardian-buff true)
    (var-set guardian-count (+ (var-get guardian-count) u1))
    (ok true)))

;; Remove a guardian
(define-public (remove-guardian (guardian principal))
  (let ((guardian-buff (get hash-bytes (principal-to-buff guardian))))
    (try! (check-owner))
    (asserts! (default-to false (map-get? guardians guardian-buff)) ERR_INVALID_GUARDIAN)
    (map-delete guardians guardian-buff)
    (var-set guardian-count (- (var-get guardian-count) u1))
    ;; Ensure threshold is still valid
    (asserts! (<= (var-get guardian-threshold) (var-get guardian-count)) ERR_INVALID_THRESHOLD)
    (ok true)))

;; Update guardian threshold
(define-public (update-threshold (new-threshold uint))
  (begin
    (try! (check-owner))
    (asserts! (<= new-threshold (var-get guardian-count)) ERR_INVALID_THRESHOLD)
    (asserts! (> new-threshold u0) ERR_INVALID_THRESHOLD)
    (var-set guardian-threshold new-threshold)
    (ok true)))

;; Initiate recovery process - can be called by any guardian
(define-public (initiate-recovery (new-owner principal))
  (let ((recovery-id (var-get recovery-nonce))
        (sender-buff (get hash-bytes (principal-to-buff tx-sender)))
        (new-owner-buff (get hash-bytes (principal-to-buff new-owner))))
    (asserts! (default-to false (map-get? guardians sender-buff)) ERR_INVALID_GUARDIAN)
    
    ;; Create new recovery process
    (map-set recovery-status {recovery-id: recovery-id}
      {
        initiator: sender-buff,
        proposed-owner: new-owner-buff,
        vote-count: u1,
        threshold: (var-get guardian-threshold),
        active: true,
        completed: false
      }
    )
    
    ;; Register the initiator's vote
    (map-set recovery-votes {recovery-id: recovery-id, guardian: sender-buff} true)
    
    ;; Increment nonce for future recovery attempts
    (var-set recovery-nonce (+ recovery-id u1))
    
    (ok recovery-id)))

;; Support a recovery process with your vote
(define-public (support-recovery (recovery-id uint))
  (let ((recovery (default-to 
                   {
                     initiator: 0x, 
                     proposed-owner: 0x, 
                     vote-count: u0, 
                     threshold: u0, 
                     active: false, 
                     completed: false
                   } 
                   (map-get? recovery-status {recovery-id: recovery-id})))
        (sender-buff (get hash-bytes (principal-to-buff tx-sender))))
    
    ;; Check if the recovery process exists and is active
    (asserts! (get active recovery) ERR_RECOVERY_NOT_ACTIVE)
    (asserts! (not (get completed recovery)) ERR_RECOVERY_COMPLETED)
    
    ;; Check if the caller is a guardian
    (asserts! (default-to false (map-get? guardians sender-buff)) ERR_INVALID_GUARDIAN)
    
    ;; Check if the guardian has already voted
    (asserts! (not (default-to false (map-get? recovery-votes {recovery-id: recovery-id, guardian: sender-buff}))) ERR_ALREADY_VOTED)
    
    ;; Register the guardian's vote
    (map-set recovery-votes {recovery-id: recovery-id, guardian: sender-buff} true)
    
    ;; Update vote count
    (map-set recovery-status {recovery-id: recovery-id}
      (merge recovery {vote-count: (+ (get vote-count recovery) u1)})
    )
    
    (ok true)))

;; Execute recovery if threshold is met
(define-public (execute-recovery (recovery-id uint))
  (let ((recovery (default-to 
                   {
                     initiator: 0x, 
                     proposed-owner: 0x, 
                     vote-count: u0, 
                     threshold: u0, 
                     active: false, 
                     completed: false
                   } 
                   (map-get? recovery-status {recovery-id: recovery-id}))))
    
    ;; Check if the recovery process exists and is active
    (asserts! (get active recovery) ERR_RECOVERY_NOT_ACTIVE)
    (asserts! (not (get completed recovery)) ERR_RECOVERY_COMPLETED)
    
    ;; Check if threshold is met
    (asserts! (>= (get vote-count recovery) (get threshold recovery)) ERR_THRESHOLD_NOT_MET)
    
    ;; Update recovery status
    (map-set recovery-status {recovery-id: recovery-id}
      (merge recovery {active: false, completed: true})
    )
    
    ;; Update owner
    (let ((new-owner (get proposed-owner recovery))
          (old-owner (var-get owner)))
      
      ;; Remove old owner
      (map-delete wallet-owners old-owner)
      
      ;; Set new owner
      (var-set owner new-owner)
      (map-set wallet-owners new-owner true)
      
      (ok true))))

;; Cancel recovery attempt (only owner can do this)
(define-public (cancel-recovery (recovery-id uint))
  (begin
    (try! (check-owner))
    (let ((recovery (default-to 
                     {
                       initiator: 0x, 
                       proposed-owner: 0x, 
                       vote-count: u0, 
                       threshold: u0, 
                       active: false, 
                       completed: false
                     } 
                     (map-get? recovery-status {recovery-id: recovery-id}))))
      
      ;; Check if the recovery process exists and is active
      (asserts! (get active recovery) ERR_RECOVERY_NOT_ACTIVE)
      (asserts! (not (get completed recovery)) ERR_RECOVERY_COMPLETED)
      
      ;; Update recovery status
      (map-set recovery-status {recovery-id: recovery-id}
        (merge recovery {active: false})
      )
      
      (ok true))))

;; Transfer funds from the wallet (only owner can do this)
(define-public (transfer (token <ft-trait>) (recipient principal) (amount uint))
  (begin
    (try! (check-owner))
    (contract-call? token transfer amount tx-sender recipient none)))

;; Transfer STX from the wallet (only owner can do this)
(define-public (transfer-stx (recipient principal) (amount uint))
  (begin
    (try! (check-owner))
    (stx-transfer? amount tx-sender recipient)))

;; Read-only functions for status checking
(define-read-only (get-owner)
  (var-get owner))

(define-read-only (get-threshold)
  (var-get guardian-threshold))

(define-read-only (is-guardian (address principal))
  (let ((address-buff (get hash-bytes (principal-to-buff address))))
    (default-to false (map-get? guardians address-buff))))

(define-read-only (get-recovery-status (recovery-id uint))
  (map-get? recovery-status {recovery-id: recovery-id}))

(define-read-only (has-voted (recovery-id uint) (guardian principal))
  (let ((guardian-buff (get hash-bytes (principal-to-buff guardian))))
    (default-to false (map-get? recovery-votes {recovery-id: recovery-id, guardian: guardian-buff}))))

(define-read-only (get-guardian-count)
  (var-get guardian-count))