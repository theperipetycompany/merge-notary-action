/**
 * @mergenotary/core — Canonical domain types, plan limits, semantic exit codes, and schemas.
 * Zero external dependencies. Runs identically on Node 22+ and Cloudflare Workers.
 *
 * SECURITY INVARIANT:
 * Every structure in this file is STRICTLY METADATA-ONLY.
 * Source code, raw git diffs, raw prompts, raw PR bodies, and raw credentials are NEVER
 * modeled or persisted in PR evaluations, receipts, session digests, or evidence binders.
 */

export const SCHEMA_VERSIONS = {
  auditReport: 'mergenotary.audit.v1',
  prEvaluation: 'mergenotary.pr-evaluation.v1',
  sessionDigest: 'mergenotary.session-digest.v1',
  notaryReceipt: 'mergenotary.receipt.v1',
  evidenceBinder: 'mergenotary.binder.v1',
  vantaEvidence: 'mergenotary.vanta-evidence.v1',
  drataEvidence: 'mergenotary.drata-evidence.v1',
  trustAttestation: 'mergenotary.trust-attestation.v1',
}         ;

export const EXIT_CODES = Object.freeze({
  CLEAN: 0,
  ERROR: 1,
  USAGE: 2,
  NOT_FOUND: 3,
  AUTH: 4,
  SOD_VIOLATION: 5,
  DRY_RUN: 10,
}         );

                                                                    

                                                     

                                   
                
                     
              
           
           

                            
                          
                               
                                   
                                            
                                   
                                 
                               
                                       
                                   
                                  
                                     
 

export const PLAN_LIMITS                                        = {
  free: {
    tier: 'free',
    displayName: 'Free OSS',
    priceMonthlyUsd: 0,
    maxRepositories: 1,
    retentionDays: 30,
    soc2Binder: false,
    extendedFrameworks: false,
    vantaDrataSync: false,
    rfc3161Anchor: true,
    publicTrustBadge: true,
  },
  starter: {
    tier: 'starter',
    displayName: 'Starter',
    priceMonthlyUsd: 49,
    maxRepositories: 10,
    retentionDays: 365,
    soc2Binder: true,
    extendedFrameworks: false,
    vantaDrataSync: false,
    rfc3161Anchor: true,
    publicTrustBadge: true,
  },
  growth: {
    tier: 'growth',
    displayName: 'Growth',
    priceMonthlyUsd: 199,
    maxRepositories: -1,
    retentionDays: 2555,
    soc2Binder: true,
    extendedFrameworks: true,
    vantaDrataSync: true,
    rfc3161Anchor: true,
    publicTrustBadge: true,
  },
}         ;

                                                                       

                              
                              
                             
                       

                                                                                                      

                                      
                        
                      
                           
                       
                     
                    
               
                 

                                  
                        
                  
                   
           
                  
                
           
                
              
                       
                     
                  
                 
            

                       
                
                
                
                
                
                 

                                                                    

                                 
                                
                            
                                    
                                                                                           
                               
                             
 

                                   
                       
                                
                                   
                               
                                
                                                                             
                                         
                                                                                           
                                                       
 

                                          
                 
                
                             
                 
                
              
               
                 
                        
              
                          
                                 
                             
                                    
                             
                             
 

                                           
                          
                                  
                             
                                                                                                
                                                 
 

                                      
                               
                         
                          
                                    
                          
                            
                               
                             
 

/**
 * Opt-in Zero-Code Agent Session Digest emitted locally by `mergenotary hook record`.
 * Contains ZERO source code, ZERO diffs, and ZERO raw prompts.
 */
                                            
                                                               
                            
                               
                              
                                                                                         
                         
                                
                              
                              
                             
                         
 

                                                                       
                                
                                   
                                     
 

/**
 * Strictly metadata-only PR record consumed by the Dual Attribution Engine.
 */
                                           
                                            
                            
                                                                                     
                              
                              
                           
                                               
                            
                                    
                            
                                    
                                    
                                    
                                            
                                              
                                                
                                                               
                                                                 
                                                         
                                                          
 

                                     
                           
                                       
                           
 

                             
                      
                             
                                   
                                             
                              
                              
                            
                         
                               
                                       
                            
                                        
                                   
                                                 
                                           
 

                                        
                                                              
                              
                            
                              
                              
                           
                                               
                            
                                   
                            
                                
                                           
                                   
                                             
                                       
                                                              
                                                   
                                           
                                   
                                                  
                                      
                                              
                                                
                                 
                                           
 

                                        
                                                             
                              
                               
                              
                                   
                              
                                             
                               
                               
                                
                                   
                                                         
                                                           
                                                             
                                                          
                                           
                                                         
 

                                       
                                                               
                             
                         
                              
                            
                           
                            
                                 
                            
                         
                                             
                               
                                     
                                   
                                     
                                              
                                           
    
 

                                
                                                               
                             
                         
                              
                            
                           
                            
                                 
                             
                                    
                                   
                         
                            
                           
                                       
                                       
                                         
 

                                              
                                            
                             
                               
                                               
                           
                                                
 

                                         
                                                               
                              
                                
                                                
                               
                            
                           
                                
                                  
                           
                                       
                                     
                                         
    
                     
                                       
                                
                                               
                                             
                                             
                                     
    
                                                            
 

                                             
                                                               
                              
                               
                                           
                                                                               
                             
                                           
                                   
                         
                                       
                     
                                       
                                             
                                             
                                     
    
                                           
 
