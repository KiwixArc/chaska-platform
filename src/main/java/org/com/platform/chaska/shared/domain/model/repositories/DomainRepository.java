package org.com.platform.chaska.shared.domain.model.repositories;


import java.util.Optional;

public interface DomainRepository<TEntity,ID> {

    Optional<TEntity> findById(ID id);

    TEntity save(TEntity entity);

    void delete(TEntity entity);
}