package integration

import (
	"testing"
	"time"
	"uuid"

	"github.com/stretchr/testify/assert"

	"github.com/openkcm/krypton/pkg/api/v1/proto/admin"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/actions"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keys"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/rootkey"
	"github.com/openkcm/krypton/pkg/api/v1/proto/test/provider"
	"github.com/openkcm/krypton/pkg/model"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

// rotationJobTimeout is the maximum time to wait for jobs in rotation tests,
// which cascade across many keys and can be slow on loaded CI runners.
const rotationJobTimeout = 3 * time.Minute

// TestRotateKey_RootLevel validates key rotation in a single-node
// hierarchy where root manages all key kinds (K0-K2).
//
//	     root
//	[k0(root) k1(tek) k2(dek)]
func TestRotateKey_RootLevel(t *testing.T) {
	t.Parallel()
	rootsrv := rootLevelInfra.Find(t, regionRoot)
	rootconn := grpcConn(t, rootsrv.listener.port)
	port := rootsrv.listener.port

	tCli := admin.NewTenantServiceClient(rootconn)
	rCli := rootkey.NewServiceClient(rootconn)
	pCli := provider.NewServiceClient(rootconn)
	kCli := keys.NewKeyServiceClient(rootconn)
	aCli := actions.NewActionServiceClient(rootconn)
	kvStore := newKeyVersionStore(t, rootsrv.db, storesql.Root)

	tenantID := createTenant(t, tCli, "tenant1")
	kmipRoot := rootLevelInfra.KMIPClient(t, regionRoot, tenantID)

	homeDir := t.TempDir()
	loginNoAuth(t, homeDir)

	k0rootID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
		TenantId: tenantID,
		Kind:     "K0",
		Name:     keyName(regionRoot),
	})
	assertKeyStateAndStatus(t, kCli, tenantID, k0rootID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
	createProviderAndBind(t, rCli, pCli, tenantID, k0rootID)
	jobID := activateKey(t, kCli, tenantID, k0rootID, false)
	isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
	assertKeyStateAndStatus(t, kCli, tenantID, k0rootID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

	// newActiveTree announces K1 -> K2 under k0 and cascade-activates them.
	newActiveTree := func(t *testing.T) (string, string) {
		t.Helper()
		k1ID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId: tenantID,
			Kind:     "K1",
			Name:     keyName(regionRoot),
			ParentId: k0rootID,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
		k2ID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId: tenantID,
			Kind:     "K2",
			Name:     keyName(regionRoot),
			ParentId: k1ID,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)

		jobID := activateKey(t, kCli, tenantID, k1ID, true)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 1, nil)
		assertLatestVersion(t, kvStore, tenantID, k2ID, 1, new(1))
		return k1ID, k2ID
	}

	// Rotating k1 alone bumps its version and reseals k2 without new material.
	t.Run("should rotate a single key and reseal its child via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, k2ID := newActiveTree(t)

		jobID := rotateKeyCli(t, homeDir, port, tenantID, k1ID, false)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertAction(t, aCli, jobID, expectedAction{
			Type:       actions.ActionType_ROTATE_KEY,
			TargetType: actions.TargetType_TARGET_TYPE_KEY,
			TargetID:   tenantID + ":" + k1ID,
			Cascading:  false,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 2, nil)
		assertLatestVersion(t, kvStore, tenantID, k2ID, 1, new(2))
	})

	// Rotating the dek creates new material while the old version stays readable.
	t.Run("should rotate key material of a dek via cli", func(t *testing.T) {
		t.Parallel()
		_, k2ID := newActiveTree(t)
		v1 := assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 1)

		jobID := rotateKeyCli(t, homeDir, port, tenantID, k2ID, false)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k2ID, 2, new(1))

		v2 := assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 2)
		assert.NotEqual(t, v1, v2, "expected new material after rotation")
		assert.Equal(t, v1, assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 1), "expected old material to remain readable")
	})

	// Resealing the dek under a rotated parent keeps its material.
	t.Run("should keep child key material when resealing via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, k2ID := newActiveTree(t)
		v1 := assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 1)

		jobID := rotateKeyCli(t, homeDir, port, tenantID, k1ID, false)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertLatestVersion(t, kvStore, tenantID, k2ID, 1, new(2))

		assert.Equal(t, v1, assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 1), "expected material to survive resealing")
		assertKMIPKeyVersionNotFound(t, kmipRoot, tenantID, k2ID, 2)
	})

	// Cascading rotation bumps the version of k1 and k2.
	t.Run("should rotate key hierarchy via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, k2ID := newActiveTree(t)
		v1 := assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 1)

		jobID := rotateKeyCli(t, homeDir, port, tenantID, k1ID, true)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertAction(t, aCli, jobID, expectedAction{
			Type:       actions.ActionType_ROTATE_KEY,
			TargetType: actions.TargetType_TARGET_TYPE_KEY,
			TargetID:   tenantID + ":" + k1ID,
			Cascading:  true,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 2, nil)
		assertLatestVersion(t, kvStore, tenantID, k2ID, 2, new(2))

		v2 := assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 2)
		assert.NotEqual(t, v1, v2, "expected new material after cascading rotation")
		assert.Equal(t, v1, assertKMIPKeyMaterial(t, kmipRoot, tenantID, k2ID, 1), "expected old material to remain readable")
	})

	// A finished rotation can be followed by another one.
	t.Run("should rotate a key repeatedly via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, k2ID := newActiveTree(t)

		for _, want := range []int{2, 3} {
			jobID := rotateKeyCli(t, homeDir, port, tenantID, k1ID, false)
			isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
			assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			assertLatestVersion(t, kvStore, tenantID, k1ID, want, nil)
			assertLatestVersion(t, kvStore, tenantID, k2ID, 1, new(want))
		}
	})

	// The tenant falls back to the one selected with 'kr select tenant'.
	t.Run("should rotate key of the selected tenant via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, _ := newActiveTree(t)

		selectHome := t.TempDir()
		loginNoAuth(t, selectHome)
		out, err := newCLICommand(t.Context(), selectHome, "select", "tenant", tenantID, "--server", "localhost:"+port).CombinedOutput()
		assert.NoError(t, err, "select tenant failed: %s", out)

		out, err = newCLICommand(t.Context(), selectHome, "rotate", "key", "--key-id", k1ID, "--json", "--server", "localhost:"+port).CombinedOutput()
		assert.NoError(t, err, "rotate failed: %s", out)
		jobID := decodeJobGroup(t, out).ID
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 2, nil)
	})

	t.Run("should fail to rotate a root key via cli", func(t *testing.T) {
		t.Parallel()
		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--key-id", k0rootID, "--server", "localhost:"+port)
		assert.Contains(t, out, "failed to rotate key")
		assert.Contains(t, out, "root key material must be rotated through its provider")
	})

	t.Run("should fail to rotate a key without material via cli", func(t *testing.T) {
		t.Parallel()
		k1ID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId: tenantID,
			Kind:     "K1",
			Name:     keyName(regionRoot),
			ParentId: k0rootID,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)

		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--key-id", k1ID, "--server", "localhost:"+port)
		assert.Contains(t, out, "failed to rotate key")
		assert.Contains(t, out, "key has no material to rotate")
	})

	t.Run("should fail to rotate a key in a non-rotatable state via cli", func(t *testing.T) {
		t.Parallel()
		tts := []struct {
			name      string
			transit   func(t *testing.T, cli keys.KeyServiceClient, tenantID, keyID string, cascading bool) string
			state     model.KeyLifeCycleState
			wantError string
		}{
			{name: "suspended", transit: suspendKey, state: model.KeyLifeCycleSuspended, wantError: "not eligible for rotation"},
			{name: "deactivated", transit: deactivateKey, state: model.KeyLifeCycleDeactivated, wantError: "not eligible for rotation"},
			{name: "compromised", transit: compromiseKey, state: model.KeyLifeCycleCompromised, wantError: "not eligible for rotation"},
			// Destroying a key destroys its versions, so the material check fails first.
			{name: "destroyed", transit: destroyKey, state: model.KeyLifeCycleDestroyed, wantError: "key has no material to rotate"},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				k1ID, _ := newActiveTree(t)
				jobID := tt.transit(t, kCli, tenantID, k1ID, true)
				isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
				assertKeyStateAndStatus(t, kCli, tenantID, k1ID, tt.state, model.KeyProcessingCompleted)

				out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--key-id", k1ID, "--server", "localhost:"+port)
				assert.Contains(t, out, "failed to rotate key")
				assert.Contains(t, out, tt.wantError)
				assertKeyStateAndStatus(t, kCli, tenantID, k1ID, tt.state, model.KeyProcessingCompleted)
				if tt.state != model.KeyLifeCycleDestroyed {
					assertLatestVersion(t, kvStore, tenantID, k1ID, 1, nil)
				}
			})
		}
	})

	t.Run("should fail to rotate a key whose parent is not active via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, k2ID := newActiveTree(t)
		jobID := suspendKey(t, kCli, tenantID, k1ID, false)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)

		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--key-id", k2ID, "--server", "localhost:"+port)
		assert.Contains(t, out, "failed to rotate key")
		assert.Contains(t, out, "parent key is in a transient state")
		assertKeyStateAndStatus(t, kCli, tenantID, k2ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k2ID, 1, new(1))
	})

	t.Run("should fail to rotate for an unknown tenant via cli", func(t *testing.T) {
		t.Parallel()
		k1ID, _ := newActiveTree(t)

		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", uuid.New().String(), "--key-id", k1ID, "--server", "localhost:"+port)
		assert.Contains(t, out, "failed to rotate key")
		assert.Contains(t, out, "tenantId is invalid")
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 1, nil)
	})

	t.Run("should fail to rotate an unknown key via cli", func(t *testing.T) {
		t.Parallel()
		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--key-id", uuid.New().String(), "--server", "localhost:"+port)
		assert.Contains(t, out, "failed to rotate key")
		assert.Contains(t, out, "not eligible for rotation")
	})

	t.Run("should fail without key identifier via cli", func(t *testing.T) {
		t.Parallel()
		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--server", "localhost:"+port)
		assert.Contains(t, out, "at least one of the flags in the group [key-id name] is required")
	})

	t.Run("should fail with both key-id and name via cli", func(t *testing.T) {
		t.Parallel()
		out := runCliExpectError(t, homeDir, "rotate", "key", "--tenant-id", tenantID, "--key-id", uuid.New().String(), "--name", "some-name", "--server", "localhost:"+port)
		assert.Contains(t, out, "if any flags in the group [key-id name] are set none of the others can be")
	})

	t.Run("should fail without a selected tenant via cli", func(t *testing.T) {
		t.Parallel()
		out := runCliExpectError(t, t.TempDir(), "rotate", "key", "--key-id", uuid.New().String(), "--server", "localhost:"+port)
		assert.Contains(t, out, "no tenant selected")
	})

	t.Run("should rotate key by name via cli", func(t *testing.T) {
		t.Parallel()
		k1Name := keyName(regionRoot)
		k1ID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId: tenantID,
			Kind:     "K1",
			Name:     k1Name,
			ParentId: k0rootID,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)

		jobID := activateKey(t, kCli, tenantID, k1ID, false)
		isJobFinished(t, aCli, jobID)
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 1, nil)

		jobID = rotateKeyByNameCli(t, homeDir, port, tenantID, k1Name, false)
		isJobFinished(t, aCli, jobID)
		assertKeyStateAndStatus(t, kCli, tenantID, k1ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		assertLatestVersion(t, kvStore, tenantID, k1ID, 2, nil)
	})
}

// TestRotateKey_RegionLevel validates key rotation in a two-level
// hierarchy: root manages K0-K1, agents (ap, eu) manage K2-K3.
//
//	           root
//	      [k0(root) k1(kek)]
//	        /            \
//	       /              \
//	      ap              eu
//	[k2(tek) k3(dek)]   [k2(tek) k3(dek)]
func TestRotateKey_RegionLevel(t *testing.T) {
	t.Parallel()
	rootsrv := regionLevelInfra.Find(t, regionRoot)
	rootconn := grpcConn(t, rootsrv.listener.port)

	tCli := admin.NewTenantServiceClient(rootconn)
	rCli := rootkey.NewServiceClient(rootconn)
	pCli := provider.NewServiceClient(rootconn)
	kCli := keys.NewKeyServiceClient(rootconn)
	aCli := actions.NewActionServiceClient(rootconn)
	kvStore := newKeyVersionStore(t, rootsrv.db, storesql.Root)

	tenantID := createTenant(t, tCli, "tenant1")

	homeDir := t.TempDir()
	loginNoAuth(t, homeDir)

	k0rootID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
		TenantId: tenantID,
		Kind:     "K0",
		Name:     keyName(regionRoot),
	})
	assertKeyStateAndStatus(t, kCli, tenantID, k0rootID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
	createProviderAndBind(t, rCli, pCli, tenantID, k0rootID)
	jobID := activateKey(t, kCli, tenantID, k0rootID, false)
	isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
	assertKeyStateAndStatus(t, kCli, tenantID, k0rootID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

	// Cascading rotation from k1 rotates and reseals keys on all agents.
	t.Run("should rotate key hierarchy across all regions via cli", func(t *testing.T) {
		t.Parallel()
		k1rootID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId: tenantID,
			Kind:     "K1",
			Name:     keyName(regionRoot),
			ParentId: k0rootID,
		})
		k2apID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId:   tenantID,
			Kind:       "K2",
			Name:       keyName(regionAp),
			ParentId:   k1rootID,
			TargetName: regionAp,
		})
		k3apID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId:   tenantID,
			Kind:       "K3",
			Name:       keyName(regionAp),
			ParentId:   k2apID,
			TargetName: regionAp,
		})
		k2euID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId:   tenantID,
			Kind:       "K2",
			Name:       keyName(regionEu),
			ParentId:   k1rootID,
			TargetName: regionEu,
		})
		k3euID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId:   tenantID,
			Kind:       "K3",
			Name:       keyName(regionEu),
			ParentId:   k2euID,
			TargetName: regionEu,
		})
		for _, id := range []string{k1rootID, k2apID, k3apID, k2euID, k3euID} {
			assertKeyStateAndStatus(t, kCli, tenantID, id, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
		}

		jobID := activateKey(t, kCli, tenantID, k1rootID, true)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		for _, id := range []string{k1rootID, k2apID, k3apID, k2euID, k3euID} {
			assertKeyStateAndStatus(t, kCli, tenantID, id, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		}

		jobID = rotateKeyCli(t, homeDir, rootsrv.listener.port, tenantID, k1rootID, true)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertAction(t, aCli, jobID, expectedAction{
			Type:       actions.ActionType_ROTATE_KEY,
			TargetType: actions.TargetType_TARGET_TYPE_KEY,
			TargetID:   tenantID + ":" + k1rootID,
			Cascading:  true,
		})
		for _, id := range []string{k1rootID, k2apID, k3apID, k2euID, k3euID} {
			assertKeyStateAndStatus(t, kCli, tenantID, id, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		}
		assertLatestVersion(t, kvStore, tenantID, k1rootID, 2, nil)
		for _, id := range []string{k2apID, k3apID, k2euID, k3euID} {
			assertLatestVersion(t, kvStore, tenantID, id, 2, new(2))
		}
	})
}

// TestRotateKey_CountryLevel validates cascading key rotation in a three-level
// hierarchy: root -> region (eu, ap) -> country (de, es, jp, sg).
//
//	                 root
//	            [k0(root) k1(kek)]
//	              /            \
//	             /              \
//	            eu              ap
//	      [k2(tek) k3(kek)]    [k2(tek) k3(kek)]
//	        /        \            /         \
//	       /          \          /           \
//	      de          es        jp           sg
//	[k4(tek) k5(dek)]    [k4(tek) k5(dek)]
func TestRotateKey_CountryLevel(t *testing.T) {
	t.Parallel()
	rootsrv := countryLevelInfra.Find(t, regionRoot)
	rootconn := grpcConn(t, rootsrv.listener.port)

	tCli := admin.NewTenantServiceClient(rootconn)
	rCli := rootkey.NewServiceClient(rootconn)
	pCli := provider.NewServiceClient(rootconn)
	kCli := keys.NewKeyServiceClient(rootconn)
	aCli := actions.NewActionServiceClient(rootconn)
	kvStore := newKeyVersionStore(t, rootsrv.db, storesql.Root)

	tenantID := createTenant(t, tCli, "tenant1")

	homeDir := t.TempDir()
	loginNoAuth(t, homeDir)

	k0rootID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
		TenantId: tenantID,
		Kind:     "K0",
		Name:     keyName(regionRoot),
	})
	assertKeyStateAndStatus(t, kCli, tenantID, k0rootID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
	createProviderAndBind(t, rCli, pCli, tenantID, k0rootID)
	jobID := activateKey(t, kCli, tenantID, k0rootID, false)
	isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
	assertKeyStateAndStatus(t, kCli, tenantID, k0rootID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

	// announce announces a key and waits until it is pre-activated.
	announce := func(t *testing.T, kind, target, parentID string) string {
		t.Helper()
		id := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId:   tenantID,
			Kind:       kind,
			Name:       keyName(target),
			ParentId:   parentID,
			TargetName: target,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, id, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
		return id
	}

	// Cascading rotation from k1 should propagate through all regions and countries.
	t.Run("should rotate key hierarchy across all regions and countries via cli", func(t *testing.T) {
		t.Parallel()
		k1rootID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
			TenantId: tenantID,
			Kind:     "K1",
			Name:     keyName(regionRoot),
			ParentId: k0rootID,
		})
		assertKeyStateAndStatus(t, kCli, tenantID, k1rootID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)

		k2euID := announce(t, "K2", regionEu, k1rootID)
		k3euID := announce(t, "K3", regionEu, k2euID)
		k4deID := announce(t, "K4", regionGermany, k3euID)
		k5deID := announce(t, "K5", regionGermany, k4deID)
		k4esID := announce(t, "K4", regionSpain, k3euID)
		k5esID := announce(t, "K5", regionSpain, k4esID)
		k2apID := announce(t, "K2", regionAp, k1rootID)
		k3apID := announce(t, "K3", regionAp, k2apID)
		k4jpID := announce(t, "K4", regionJapan, k3apID)
		k5jpID := announce(t, "K5", regionJapan, k4jpID)
		k4sgID := announce(t, "K4", regionSingapore, k3apID)
		k5sgID := announce(t, "K5", regionSingapore, k4sgID)
		all := []string{
			k1rootID,
			k2euID, k3euID, k4deID, k5deID, k4esID, k5esID,
			k2apID, k3apID, k4jpID, k5jpID, k4sgID, k5sgID,
		}

		jobID := activateKey(t, kCli, tenantID, k1rootID, true)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		for _, id := range all {
			assertKeyStateAndStatus(t, kCli, tenantID, id, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		}

		jobID = rotateKeyCli(t, homeDir, rootsrv.listener.port, tenantID, k1rootID, true)
		isJobFinishedWithin(t, aCli, jobID, rotationJobTimeout)
		assertAction(t, aCli, jobID, expectedAction{
			Type:       actions.ActionType_ROTATE_KEY,
			TargetType: actions.TargetType_TARGET_TYPE_KEY,
			TargetID:   tenantID + ":" + k1rootID,
			Cascading:  true,
		})
		for _, id := range all {
			assertKeyStateAndStatus(t, kCli, tenantID, id, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		}
		assertLatestVersion(t, kvStore, tenantID, k1rootID, 2, nil)
		for _, id := range all[1:] {
			assertLatestVersion(t, kvStore, tenantID, id, 2, new(2))
		}
	})
}
