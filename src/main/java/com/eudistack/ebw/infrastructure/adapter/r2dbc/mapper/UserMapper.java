package com.eudistack.ebw.infrastructure.adapter.r2dbc.mapper;

import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.infrastructure.adapter.r2dbc.entity.WalletUserEntity;

public final class UserMapper {

    private UserMapper() {}

    public static WalletUser toDomain(WalletUserEntity entity) {
        return new WalletUser(entity.getId(), entity.getEmail(), entity.getWebauthnUserHandle(),
                entity.getCreatedAt(), entity.getUpdatedAt(), entity.getLocale(), entity.getPersonRef());
    }

    public static WalletUserEntity toEntity(WalletUser domain) {
        var entity = new WalletUserEntity(domain.getId(), domain.getEmail(), domain.getWebauthnUserHandle(),
                domain.getCreatedAt(), domain.getUpdatedAt());
        entity.setLocale(domain.getLocale());
        entity.setPersonRef(domain.getPersonRef());
        return entity;
    }
}
