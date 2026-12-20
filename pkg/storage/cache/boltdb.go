package cache

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"go.etcd.io/bbolt"

	zerr "zotregistry.dev/zot/v2/errors"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/constants"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

type BoltDBDriver struct {
	rootDir     string
	db          *bbolt.DB
	log         zlog.Logger
	useRelPaths bool          // whether or not to use relative paths, should be true for filesystem and false for s3
	claimLease  time.Duration // how long a reclaim claim stays live (see types.BlobRefIndex)
	// tx is the read-write transaction of the batch this driver is a view of, nil outside one
	// (see WriteBatch)
	tx *bbolt.Tx
}

// update runs fn in a read-write transaction: the batch's in a batch view, one of its own,
// committed and synced to disk, otherwise.
func (d *BoltDBDriver) update(fn func(tx *bbolt.Tx) error) error {
	if d.tx != nil {
		return fn(d.tx)
	}

	return d.db.Update(fn)
}

// view runs fn in a read-only transaction, or in a batch view in the batch's transaction, which
// is the one that sees the batch's writes. Opening another meanwhile could deadlock: bbolt may
// have to remap the file for the open read-write transaction, which waits for read-only ones.
func (d *BoltDBDriver) view(fn func(tx *bbolt.Tx) error) error {
	if d.tx != nil {
		return fn(d.tx)
	}

	return d.db.View(fn)
}

/*
WriteBatch runs write with a view of d whose reads and writes all run in one read-write
transaction, committed, with one sync to disk, once write returns nil, and rolled back
otherwise. Each write outside a batch pays for a sync of its own. The transaction holds bbolt's
write lock until write returns, so writes through d itself, from any goroutine, wait for it:
write must use only the view. Called on a view, write runs in the enclosing batch.
*/
func (d *BoltDBDriver) WriteBatch(write func(batch storageTypes.Cache) error) error {
	if d.tx != nil {
		return write(d)
	}

	return d.db.Update(func(tx *bbolt.Tx) error {
		batch := *d
		batch.tx = tx

		return write(&batch)
	})
}

type BoltDBDriverParameters struct {
	RootDir     string
	Name        string
	UseRelPaths bool
}

func NewBoltDBCache(parameters any, log zlog.Logger) (*BoltDBDriver, error) {
	properParameters, ok := parameters.(BoltDBDriverParameters)
	if !ok {
		log.Error().Err(zerr.ErrTypeAssertionFailed).Msgf("failed to cast type, expected type '%T' but got '%T'",
			BoltDBDriverParameters{}, parameters)

		return nil, zerr.ErrTypeAssertionFailed
	}

	err := os.MkdirAll(properParameters.RootDir, constants.DefaultDirPerms)
	if err != nil {
		log.Error().Err(err).Str("directory", properParameters.RootDir).Msg("failed to create directory for cache db")

		return nil, err
	}

	dbPath := path.Join(properParameters.RootDir, properParameters.Name+constants.DBExtensionName)
	dbOpts := &bbolt.Options{
		Timeout:      constants.DBCacheLockCheckTimeout,
		FreelistType: bbolt.FreelistArrayType,
	}

	cacheDB, err := bbolt.Open(dbPath, 0o600, dbOpts) //nolint:mnd
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			err := fmt.Errorf("%w: %w, path '%s'", zerr.ErrTimeout, zerr.ErrDatabaseFileAlreadyInUse, dbPath)

			log.Error().Err(err).Str("dbPath", dbPath).Msg("failed to create cache db")

			return nil, err
		}

		log.Error().Err(err).Str("dbPath", dbPath).Msg("failed to create cache db")

		return nil, err
	}

	if err := cacheDB.Update(func(tx *bbolt.Tx) error {
		for _, bucket := range []string{constants.BlobsCache, constants.BlobRefsBucket} {
			if _, err := tx.CreateBucketIfNotExists([]byte(bucket)); err != nil {
				// this is a serious failure
				log.Error().Err(err).Str("dbPath", dbPath).Msg("failed to create a root bucket")

				return err
			}
		}

		return nil
	}); err != nil {
		// something went wrong
		log.Error().Err(err).Msg("failed to create a cache")

		return nil, err
	}

	return &BoltDBDriver{
		rootDir:     properParameters.RootDir,
		db:          cacheDB,
		useRelPaths: properParameters.UseRelPaths,
		log:         log,
		claimLease:  constants.DefaultReclaimClaimLease,
	}, nil
}

func (d *BoltDBDriver) UsesRelativePaths() bool {
	return d.useRelPaths
}

func (d *BoltDBDriver) Name() string {
	return "boltdb"
}

func (d *BoltDBDriver) PutBlob(digest godigest.Digest, path string) error {
	if path == "" {
		d.log.Error().Err(zerr.ErrEmptyValue).Str("digest", digest.String()).
			Msg("failed to put blob due to empty path being provided")

		return zerr.ErrEmptyValue
	}

	// use only relative (to rootDir) paths on blobs
	var err error
	if d.useRelPaths {
		path, err = filepath.Rel(d.rootDir, path)
		if err != nil {
			d.log.Error().Err(err).Str("path", path).Msg("failed to get relative path")
		}
	}

	if err := d.update(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			// this is a serious failure
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket, err := root.CreateBucketIfNotExists([]byte(digest.String()))
		if err != nil {
			// this is a serious failure
			d.log.Error().Err(err).Str("bucket", digest.String()).Msg("failed to create a bucket")

			return err
		}

		// create nested deduped bucket where we store all the deduped blobs + original blob
		deduped, err := bucket.CreateBucketIfNotExists([]byte(constants.DuplicatesBucket))
		if err != nil {
			// this is a serious failure
			d.log.Error().Err(err).Str("bucket", constants.DuplicatesBucket).Msg("failed to create a bucket")

			return err
		}

		if err := deduped.Put([]byte(path), nil); err != nil {
			d.log.Error().Err(err).Str("bucket", constants.DuplicatesBucket).Str("value", path).Msg("failed to put record")

			return err
		}

		// create origin bucket and insert only the original blob
		origin := bucket.Bucket([]byte(constants.OriginalBucket))
		if origin == nil {
			// if the bucket doesn't exist yet then 'path' is the original blob
			origin, err := bucket.CreateBucket([]byte(constants.OriginalBucket))
			if err != nil {
				// this is a serious failure
				d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Msg("failed to create a bucket")

				return err
			}

			if err := origin.Put([]byte(path), nil); err != nil {
				d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Str("value", path).Msg("failed to put record")

				return err
			}
		}

		return nil
	}); err != nil {
		return err
	}

	return nil
}

func (d *BoltDBDriver) PutDuplicate(digest godigest.Digest, path string) error {
	if path == "" {
		d.log.Error().Err(zerr.ErrEmptyValue).Str("digest", digest.String()).
			Msg("failed to put duplicate due to empty path being provided")

		return zerr.ErrEmptyValue
	}

	if d.useRelPaths {
		rel, err := filepath.Rel(d.rootDir, path)
		if err != nil {
			d.log.Error().Err(err).Str("path", path).Msg("failed to get relative path")

			return err
		}

		path = rel
	}

	return d.update(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket := root.Bucket([]byte(digest.String()))
		if bucket == nil || d.getOne(bucket.Bucket([]byte(constants.OriginalBucket))) == nil {
			return zerr.ErrCacheMiss
		}

		deduped, err := bucket.CreateBucketIfNotExists([]byte(constants.DuplicatesBucket))
		if err != nil {
			d.log.Error().Err(err).Str("bucket", constants.DuplicatesBucket).Msg("failed to create a bucket")

			return err
		}

		if err := deduped.Put([]byte(path), nil); err != nil {
			d.log.Error().Err(err).Str("bucket", constants.DuplicatesBucket).Str("value", path).Msg("failed to put record")

			return err
		}

		return nil
	})
}

func (d *BoltDBDriver) ReplaceBlob(digest godigest.Digest, oldPath, newPath string) error {
	if oldPath == "" || newPath == "" {
		return zerr.ErrEmptyValue
	}

	if d.useRelPaths {
		rel, err := filepath.Rel(d.rootDir, oldPath)
		if err != nil {
			d.log.Error().Err(err).Str("path", oldPath).Msg("failed to get relative path")

			return err
		}

		oldPath = rel

		rel, err = filepath.Rel(d.rootDir, newPath)
		if err != nil {
			d.log.Error().Err(err).Str("path", newPath).Msg("failed to get relative path")

			return err
		}

		newPath = rel
	}

	return d.update(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket := root.Bucket([]byte(digest.String()))
		if bucket == nil {
			return zerr.ErrCacheConflict
		}

		origin := bucket.Bucket([]byte(constants.OriginalBucket))
		deduped := bucket.Bucket([]byte(constants.DuplicatesBucket))

		if string(d.getOne(origin)) != oldPath || !hasKey(deduped, newPath) {
			return zerr.ErrCacheConflict
		}

		if err := origin.Delete([]byte(oldPath)); err != nil {
			d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Str("value", oldPath).
				Msg("failed to delete record")

			return err
		}

		if err := origin.Put([]byte(newPath), nil); err != nil {
			d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Str("value", newPath).Msg("failed to put record")

			return err
		}

		return nil
	})
}

func (d *BoltDBDriver) SetOrigin(digest godigest.Digest, originPath string) error {
	if originPath == "" {
		d.log.Error().Err(zerr.ErrEmptyValue).Str("digest", digest.String()).
			Msg("failed to set origin due to empty path being provided")

		return zerr.ErrEmptyValue
	}

	comparePath := originPath
	if d.useRelPaths {
		rel, err := filepath.Rel(d.rootDir, originPath)
		if err != nil {
			d.log.Error().Err(err).Str("path", originPath).Msg("failed to get relative path")

			return err
		}

		comparePath = rel
	}

	if comparePath == "" {
		return zerr.ErrEmptyValue
	}

	// Single Update transaction: replace origin in place and keep the duplicate set.
	return d.update(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket, err := root.CreateBucketIfNotExists([]byte(digest.String()))
		if err != nil {
			d.log.Error().Err(err).Str("bucket", digest.String()).Msg("failed to create a bucket")

			return err
		}

		deduped, err := bucket.CreateBucketIfNotExists([]byte(constants.DuplicatesBucket))
		if err != nil {
			d.log.Error().Err(err).Str("bucket", constants.DuplicatesBucket).Msg("failed to create a bucket")

			return err
		}

		if err := deduped.Put([]byte(comparePath), nil); err != nil {
			d.log.Error().Err(err).Str("bucket", constants.DuplicatesBucket).Str("value", comparePath).
				Msg("failed to put record")

			return err
		}

		origin := bucket.Bucket([]byte(constants.OriginalBucket))

		switch {
		case origin == nil:
			origin, err = bucket.CreateBucket([]byte(constants.OriginalBucket))
			if err != nil {
				d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Msg("failed to create a bucket")

				return err
			}
		case string(d.getOne(origin)) == comparePath:
			return nil
		default:
			for {
				stale := d.getOne(origin)
				if stale == nil {
					break
				}

				if err := origin.Delete(stale); err != nil {
					d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Str("value", string(stale)).
						Msg("failed to delete stale origin")

					return err
				}
			}
		}

		if err := origin.Put([]byte(comparePath), nil); err != nil {
			d.log.Error().Err(err).Str("bucket", constants.OriginalBucket).Str("value", comparePath).
				Msg("failed to put record")

			return err
		}

		return nil
	})
}

func (d *BoltDBDriver) GetAllBlobs(digest godigest.Digest) ([]string, error) {
	var blobPath strings.Builder

	blobPaths := []string{}

	if err := d.view(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			// this is a serious failure
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket := root.Bucket([]byte(digest.String()))
		if bucket != nil {
			origin := bucket.Bucket([]byte(constants.OriginalBucket))
			blobPath.Write(d.getOne(origin))
			originBlob := blobPath.String()

			blobPaths = append(blobPaths, originBlob)

			deduped := bucket.Bucket([]byte(constants.DuplicatesBucket))
			if deduped != nil {
				cursor := deduped.Cursor()

				for k, _ := cursor.First(); k != nil; k, _ = cursor.Next() {
					var blobPath strings.Builder

					blobPath.Write(k)

					duplicateBlob := blobPath.String()

					if duplicateBlob != originBlob {
						blobPaths = append(blobPaths, duplicateBlob)
					}
				}

				return nil
			}
		}

		return zerr.ErrCacheMiss
	}); err != nil {
		return nil, err
	}

	return blobPaths, nil
}

func (d *BoltDBDriver) GetBlob(digest godigest.Digest) (string, error) {
	var blobPath strings.Builder

	if err := d.view(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			// this is a serious failure
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket := root.Bucket([]byte(digest.String()))
		if bucket != nil {
			origin := bucket.Bucket([]byte(constants.OriginalBucket))
			blobPath.Write(d.getOne(origin))

			return nil
		}

		return zerr.ErrCacheMiss
	}); err != nil {
		return "", err
	}

	return blobPath.String(), nil
}

func (d *BoltDBDriver) HasBlob(digest godigest.Digest, blob string) bool {
	// records are stored relative to rootDir, as PutBlob wrote them
	if d.useRelPaths {
		relBlob, err := filepath.Rel(d.rootDir, blob)
		if err != nil {
			d.log.Error().Err(err).Str("path", blob).Msg("failed to get relative path")
		} else {
			blob = relBlob
		}
	}

	if err := d.view(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			// this is a serious failure
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		bucket := root.Bucket([]byte(digest.String()))
		if bucket == nil {
			return zerr.ErrCacheMiss
		}

		origin := bucket.Bucket([]byte(constants.OriginalBucket))
		if origin == nil {
			return zerr.ErrCacheMiss
		}

		deduped := bucket.Bucket([]byte(constants.DuplicatesBucket))
		if deduped == nil {
			return zerr.ErrCacheMiss
		}

		if !hasKey(origin, blob) {
			if !hasKey(deduped, blob) {
				return zerr.ErrCacheMiss
			}
		}

		return nil
	}); err != nil {
		return false
	}

	return true
}

// hasKey reports whether bucket holds key. Paths are stored with no value, and Get returns nil
// for an empty value written in the open read-write transaction, so a batch (see WriteBatch)
// would miss its own records: the key itself is looked up instead.
func hasKey(bucket *bbolt.Bucket, key string) bool {
	if bucket == nil {
		return false
	}

	found, _ := bucket.Cursor().Seek([]byte(key))

	return string(found) == key
}

func (d *BoltDBDriver) getOne(bucket *bbolt.Bucket) []byte {
	if bucket != nil {
		cursor := bucket.Cursor()
		k, _ := cursor.First()

		return k
	}

	return nil
}

func (d *BoltDBDriver) DeleteBlob(digest godigest.Digest, path string) error {
	// use only relative (to rootDir) paths on blobs
	var err error
	if d.useRelPaths {
		path, err = filepath.Rel(d.rootDir, path)
		if err != nil {
			d.log.Error().Err(err).Str("path", path).Msg("failed to get relative path")
		}
	}

	if err := d.update(func(tx *bbolt.Tx) error {
		root := tx.Bucket([]byte(constants.BlobsCache))
		if root == nil {
			// this is a serious failure
			err := zerr.ErrCacheRootBucket
			d.log.Error().Err(err).Msg("failed to access root bucket")

			return err
		}

		// An untracked digest is not an error: the delete is idempotent, as it is in the
		// Redis and DynamoDB drivers.
		bucket := root.Bucket([]byte(digest.String()))
		if bucket == nil {
			return nil
		}

		deduped := bucket.Bucket([]byte(constants.DuplicatesBucket))
		if deduped == nil {
			return nil
		}

		if err := deduped.Delete([]byte(path)); err != nil {
			d.log.Error().Err(err).Str("digest", digest.String()).Str("bucket", constants.DuplicatesBucket).
				Str("path", path).Msg("failed to delete")

			return err
		}

		origin := bucket.Bucket([]byte(constants.OriginalBucket))
		if origin != nil {
			originBlob := d.getOne(origin)
			if originBlob != nil && string(originBlob) == path {
				if err := origin.Delete([]byte(path)); err != nil {
					d.log.Error().Err(err).Str("digest", digest.String()).Str("bucket", constants.OriginalBucket).
						Str("path", path).Msg("failed to delete")

					return err
				}

				// move next candidate to origin bucket, next GetKey will return this one and storage will move the content here
				dedupedBlob := d.getOne(deduped)
				if dedupedBlob != nil {
					if err := origin.Put(dedupedBlob, nil); err != nil {
						d.log.Error().Err(err).Str("digest", digest.String()).Str("bucket", constants.OriginalBucket).Str("path", path).
							Msg("failed to put")

						return err
					}
				}
			}
		}

		// if no key in origin bucket then digest bucket is empty, remove it
		k := d.getOne(origin)
		if k == nil {
			d.log.Debug().Str("digest", digest.String()).Str("path", path).Msg("deleting empty bucket")
			if err := root.DeleteBucket([]byte(digest)); err != nil {
				d.log.Error().Err(err).Str("digest", digest.String()).Str("bucket", digest.String()).Str("path", path).
					Msg("failed to delete")

				return err
			}
		}

		return nil
	}); err != nil {
		return err
	}

	return nil
}
