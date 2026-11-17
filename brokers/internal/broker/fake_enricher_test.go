package broker_test

import (
	"context"
	"errors"
	"fmt"
	"slices"

	providerErrors "github.com/canonical/authd/brokers/internal/providers/errors"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/log"
	"golang.org/x/oauth2"
)

type fakeUnixIDOutcome struct {
	value      *uint32
	missing    bool
	unreadable error
}

func fakeUnixIDValue(value uint32) fakeUnixIDOutcome {
	return fakeUnixIDOutcome{value: &value}
}

func fakeUnixIDMissing() fakeUnixIDOutcome {
	return fakeUnixIDOutcome{missing: true}
}

func fakeUnixIDUnreadable(err error) fakeUnixIDOutcome {
	return fakeUnixIDOutcome{unreadable: err}
}

type fakeUnixAttributeEnricher struct {
	uid          fakeUnixIDOutcome
	gid          fakeUnixIDOutcome
	gidByUGID    map[string]fakeUnixIDOutcome
	beforeEnrich func()
	bareErr      error

	calls            int
	config           info.UnixAttributeConfig
	fetchedGroups    info.GroupFetchResult
	enrichmentErrors []error
	tokens           []*oauth2.Token
}

func (f *fakeUnixAttributeEnricher) enrich(
	ctx context.Context,
	user info.User,
	groupFetchResult info.GroupFetchResult,
	_ string,
	_ string,
	graphToken *oauth2.Token,
	_ map[string]interface{},
	_ []byte,
	config info.UnixAttributeConfig,
) (info.User, error) {
	f.calls++
	f.tokens = append(f.tokens, graphToken)
	f.config = config
	f.fetchedGroups = groupFetchResult
	if f.beforeEnrich != nil {
		f.beforeEnrich()
	}
	if f.bareErr != nil {
		return info.User{}, f.bareErr
	}
	if config.UIDAttribute != "" {
		if err := ctx.Err(); err != nil {
			return info.User{}, err
		}
	}

	enriched := user
	var unreadable []error
	if config.UIDAttribute == "" {
		enriched.UID = nil
	} else {
		outcome := f.uid
		switch {
		case outcome.unreadable != nil:
			cause := outcome.unreadable
			if isBareUnixEnrichmentError(cause) {
				return info.User{}, cause
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return info.User{}, ctxErr
			}
			if config.UIDRequired {
				unreadable = append(unreadable, fakeRequiredAttributeError(info.ErrUnixUIDRequired, cause))
			} else {
				log.Warningf(ctx, "Could not read Unix UID attribute %q, keeping the cached value: %v", config.UIDAttribute, cause)
			}
		case outcome.missing || outcome.value == nil:
			enriched.UID = nil
			if config.UIDRequired {
				unreadable = append(unreadable, fmt.Errorf("%w: Unix UID attribute %q is missing", info.ErrUnixUIDMissing, config.UIDAttribute))
			}
		default:
			value := *outcome.value
			enriched.UID = &value
		}
	}

	enriched.Groups = slices.Clone(groupFetchResult.Groups)
	if config.GIDAttribute != "" {
		gidAttributeErr := f.gid.unreadable
		if gidAttributeErr == nil {
			gidAttributeErr = groupFetchResult.GIDAttributeError
		}
		if gidAttributeErr != nil {
			if isBareUnixEnrichmentError(gidAttributeErr) {
				return info.User{}, gidAttributeErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return info.User{}, ctxErr
			}
			restoreCachedGIDs(enriched.Groups, user.Groups)
			if config.GIDRequired {
				unreadable = append(unreadable, fakeRequiredAttributeError(info.ErrUnixGIDRequired, gidAttributeErr))
			} else {
				log.Warningf(ctx, "Could not read Unix GID attribute %q, keeping the cached value: %v", config.GIDAttribute, gidAttributeErr)
			}
		} else {
			missingGID := false
			missingReported := false
			gidUnreadableReported := false
			for i := range enriched.Groups {
				group := &enriched.Groups[i]
				if group.UGID == "" {
					continue
				}
				outcome, ok := f.gidByUGID[group.UGID]
				if !ok {
					outcome = f.gid
				}
				if outcome.unreadable != nil {
					if isBareUnixEnrichmentError(outcome.unreadable) {
						return info.User{}, outcome.unreadable
					}
					if ctxErr := ctx.Err(); ctxErr != nil {
						return info.User{}, ctxErr
					}
					restoreCachedGID(group, user.Groups)
					if config.GIDRequired && !gidUnreadableReported {
						gidUnreadableReported = true
						unreadable = append(unreadable, fakeRequiredAttributeError(info.ErrUnixGIDRequired, outcome.unreadable))
					} else if !config.GIDRequired {
						log.Warningf(ctx, "Could not read Unix GID attribute %q, keeping the cached value: %v", config.GIDAttribute, outcome.unreadable)
					}
					continue
				}
				if outcome.missing || outcome.value == nil {
					group.GID = nil
					missingGID = true
					continue
				}
				value := *outcome.value
				group.GID = &value
			}
			if missingGID && config.GIDRequired && !missingReported {
				unreadable = append(unreadable, fmt.Errorf("%w: Unix GID is missing for a remote group", info.ErrUnixGIDMissing))
			}
		}
	}

	if len(unreadable) > 0 {
		err := fmt.Errorf("%w: %w", info.ErrUnixAttributePartial, errors.Join(unreadable...))
		f.enrichmentErrors = append(f.enrichmentErrors, err)
		return enriched, err
	}
	f.enrichmentErrors = append(f.enrichmentErrors, nil)
	return enriched, nil
}

func isBareUnixEnrichmentError(err error) bool {
	return errors.Is(err, providerErrors.ErrDeviceDisabled) || errors.Is(err, providerErrors.ErrInvalidRedirectURI)
}

func fakeRequiredAttributeError(required error, cause error) error {
	return fmt.Errorf("%w: %w", info.ErrUnixAttributeRequired, fmt.Errorf("%w: %w", required, cause))
}

func restoreCachedGIDs(groups, cached []info.Group) {
	cachedGIDs := make(map[string]uint32, len(cached))
	for _, group := range cached {
		if group.UGID == "" || group.GID == nil {
			continue
		}
		if _, ok := cachedGIDs[group.UGID]; !ok {
			cachedGIDs[group.UGID] = *group.GID
		}
	}
	for i := range groups {
		if groups[i].UGID == "" || groups[i].GID != nil {
			continue
		}
		if gid, ok := cachedGIDs[groups[i].UGID]; ok {
			groups[i].GID = &gid
		}
	}
}

func restoreCachedGID(group *info.Group, cached []info.Group) {
	if group.UGID == "" || group.GID != nil {
		return
	}
	for _, cachedGroup := range cached {
		if cachedGroup.UGID == group.UGID && cachedGroup.GID != nil {
			gid := *cachedGroup.GID
			group.GID = &gid
			return
		}
	}
}
