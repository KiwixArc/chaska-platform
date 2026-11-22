package org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;
import org.springframework.data.jpa.repository.JpaRepository;


public abstract class BaseJpaRepository<TEntity,ID> implements DomainRepository<TEntity,ID>{
    protected final JpaRepository<TEntity,ID> jpaRepository;

    protected BaseJpaRepository(JpaRepository<TEntity,ID> jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public java.util.Optional<TEntity> findById(ID id) {
        return jpaRepository.findById(id);
    }

    @Override
    public TEntity save(TEntity entity) {
        return jpaRepository.save(entity);
    }

    @Override
    public void delete(TEntity entity) {
        jpaRepository.delete(entity);
    }
}
