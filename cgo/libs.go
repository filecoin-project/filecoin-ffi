package cgo

/*
#cgo linux LDFLAGS: ${SRCDIR}/../libfilcrypto.a
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_blockstore_get
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_blockstore_has
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_blockstore_put
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_blockstore_put_many
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_extern_get_beacon_randomness
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_extern_get_chain_randomness
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_extern_get_tipset_cid
#cgo linux LDFLAGS: -Wl,--ignore-unresolved-symbol=cgo_extern_verify_consensus_fault
#cgo darwin LDFLAGS: ${SRCDIR}/../libfilcrypto.a
#cgo darwin LDFLAGS: -Wl,-U,_cgo_blockstore_get
#cgo darwin LDFLAGS: -Wl,-U,_cgo_blockstore_has
#cgo darwin LDFLAGS: -Wl,-U,_cgo_blockstore_put
#cgo darwin LDFLAGS: -Wl,-U,_cgo_blockstore_put_many
#cgo darwin LDFLAGS: -Wl,-U,_cgo_extern_get_beacon_randomness
#cgo darwin LDFLAGS: -Wl,-U,_cgo_extern_get_chain_randomness
#cgo darwin LDFLAGS: -Wl,-U,_cgo_extern_get_tipset_cid
#cgo darwin LDFLAGS: -Wl,-U,_cgo_extern_verify_consensus_fault
#include "../filcrypto.h"
#include <stdlib.h>
*/
import "C"

// libs_generated.go, installed alongside libfilcrypto.a, links the native
// libraries it depends on. Referencing it here fails the build when it is
// missing, rather than leaving those symbols unresolved until runtime.
var _ = filcryptoLibs
