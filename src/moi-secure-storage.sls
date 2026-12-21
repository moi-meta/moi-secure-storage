(library (moi-secure-storage)
  (export put! with-secret delete! perform)
  (import (chezscheme) (prefix (moi async) async/))

  ;; These pointers belong to native memory. Never let a moving Scheme object
  ;; cross the potentially blocking store call while collection is enabled.
  (define access (foreign-procedure __collect_safe "moi_vault_access" (int void* void* int) int))
  (define erase (foreign-procedure "moi_vault_erase" (void*) void))
  (define (valid-id? s)
    (and (string? s) (<= 1 (string-length s) 96)
         (for-all (lambda (c)
                    (or (char<=? #\a c #\z) (char<=? #\0 c #\9)
                        (memv c '(#\. #\- #\_))))
                  (string->list s))))
  (define (result n)
    (case n
      [(-1) 'missing] [(-2) 'locked] [(-3) 'cancelled] [(-4) 'invalidated]
      [(0) 'ok] [else 'unavailable]))

  (define (request op app name bytes consume)
    (unless (and (valid-id? app) (valid-id? name))
      (error 'secure-storage "expected lowercase ASCII app and item identifiers"))
    (let* ([target (string-append "moi/v1/" app "/" name)]
           [n (if bytes (bytevector-length bytes) 0)]
           [ptr (foreign-alloc (+ 2048 256))] [id (+ ptr 2048)])
      (dynamic-wind
        void
        (lambda ()
          (do ([i 0 (+ i 1)]) ((= i (string-length target)) (foreign-set! 'unsigned-8 id i 0))
            (foreign-set! 'unsigned-8 id i (char->integer (string-ref target i))))
          (do ([i 0 (+ i 1)]) ((= i n))
            (foreign-set! 'unsigned-8 ptr i (bytevector-u8-ref bytes i)))
          (let ([rc (access op id ptr n)])
            (cond [(and consume (<= 1 rc 2048))
                   (let ([b (make-bytevector rc 0)])
                     (dynamic-wind
                       void
                       (lambda ()
                         (do ([i 0 (+ i 1)]) ((= i rc))
                           (bytevector-u8-set! b i (foreign-ref 'unsigned-8 ptr i)))
                         (erase ptr)
                         (consume b)
                         'ok)
                       (lambda () (bytevector-fill! b 0))))]
                  [(and consume (= rc 0)) 'invalidated]
                  [else (result rc)])))
        (lambda () (erase ptr) (foreign-free ptr)))))

  (define (put! app name bytes)
    (unless (and (bytevector? bytes) (<= 1 (bytevector-length bytes) 2048))
      (error 'put! "expected 1 to 2048 secret bytes"))
    (request 0 app name bytes #f))
  (define (with-secret app name consume)
    (unless (procedure? consume) (error 'with-secret "expected a consumer"))
    (request 1 app name #f consume))
  (define (delete! app name) (request 2 app name #f #f))

  ;; A worker can only deliver a status. In particular, never forward a
  ;; consumer's return value, an arbitrary exception or secret-bearing data.
  (define (perform key thunk)
    (async/perform key
      (lambda (report cancelled?)
        (if (cancelled?) 'cancelled
            (guard (e [else 'failed])
              (let ([status (thunk)])
                (cond [(cancelled?) 'cancelled]
                      [(memq status '(ok missing locked cancelled invalidated unavailable)) status]
                      [else 'failed])))))
      #f 'moi-secure-storage)))
