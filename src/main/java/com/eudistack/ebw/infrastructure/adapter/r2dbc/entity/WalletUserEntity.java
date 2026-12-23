package com.eudistack.ebw.infrastructure.adapter.r2dbc.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.Transient;
import org.springframework.data.domain.Persistable;
import org.springframework.data.relational.core.mapping.Table;

import java.time.Instant;
import java.util.UUID;

@Table("wallet_user")
public class WalletUserEntity implements Persistable<UUID> {

    @Id
    private UUID id;
    private String email;
    private byte[] webauthnUserHandle;
    private Instant createdAt;
    private Instant updatedAt;
    private String locale;
    private String personRef;

    @Transient
    private boolean isNew = false;

    public WalletUserEntity() {}

    public WalletUserEntity(UUID id, String email, byte[] webauthnUserHandle, Instant createdAt, Instant updatedAt) {
        this.id = id;
        this.email = email;
        this.webauthnUserHandle = webauthnUserHandle;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    @Override
    public boolean isNew() { return isNew; }
    public void markNew() { this.isNew = true; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public byte[] getWebauthnUserHandle() { return webauthnUserHandle; }
    public void setWebauthnUserHandle(byte[] webauthnUserHandle) { this.webauthnUserHandle = webauthnUserHandle; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getLocale() { return locale; }
    public void setLocale(String locale) { this.locale = locale; }
    public String getPersonRef() { return personRef; }
    public void setPersonRef(String personRef) { this.personRef = personRef; }
}
