// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * RenkuOS Reverse-Venus PCI BAR2 Write-Back (WB) Shared Memory Linux driver.
 *
 * Inside the RenkuOS NVMM GPU microVM, BAR2 of the virtual Renku Venus PCI
 * device (1B36:5645) is backed by regular host RAM mapped WB in EPT/NPT.
 * Linux sysfs resource2 / resource2_wc forces UC- / WC PAT attributes for
 * PCI MMIO ranges, making guest ring reads uncached and 720p+ pixel writes
 * ~100 MB/s under nested NPT. This driver exposes /dev/renku_venus_shm with
 * explicit WB (pgprot_writeback) mappings so both host and guest access the
 * shared ring and pixel arena at full hardware-coherent cached RAM speed.
 */

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/ioctl.h>
#include <linux/iosys-map.h>
#include <linux/kref.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/pgtable.h>
#include <linux/pm.h>
#include <linux/pm_wakeup.h>
#include <linux/poll.h>
#include <linux/suspend.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#define RENKU_VENUS_VENDOR_ID	0x1B36U
#define RENKU_VENUS_DEVICE_ID	0x5645U
#define RENKU_VENUS_MAX_SHM	(512ULL << 20)

#define RENKU_VENUS_IOC_MAGIC	'V'

#define RENKU_VENUS_EXPORT_DMABUF	(1U << 0)

struct renku_venus_export_slice {
	__u64 offset;	/* byte offset in /dev/renku_venus_shm (BAR2 or BAR2+BAR4) */
	__u64 size;	/* page-aligned byte length (> 0) */
	__u32 flags;	/* 0 = anon_inode SHM slice; RENKU_VENUS_EXPORT_DMABUF = kernel dma-buf */
	__s32 fd;	/* out: O_RDWR|O_CLOEXEC fd */
};

#define RENKU_VENUS_IOC_EXPORT_SLICE \
	_IOWR(RENKU_VENUS_IOC_MAGIC, 1, struct renku_venus_export_slice)

#define RENKU_VENUS_IOC_GET_STATUS \
	_IOR(RENKU_VENUS_IOC_MAGIC, 2, __u32)

#define VENUS_REG_STATUS		0x008U
#define VENUS_STATUS_GUEST_READY	(1U << 1)
#define VENUS_STATUS_HOST_SUSPEND	(1U << 6)
#define VENUS_STATUS_GUEST_SUSPENDED	(1U << 7)
#define RENKU_VENUS_MAX_PM_LINKS	8U

struct renku_venus_dev {
	struct kref refcount;
	struct pci_dev *pdev;
	void __iomem *bar0_va;
	phys_addr_t bar2_phys;
	resource_size_t bar2_size;
	phys_addr_t bar4_phys;
	resource_size_t bar4_size;
	struct miscdevice misc;
	wait_queue_head_t wq;
	atomic_t irq_seq;
	atomic_t removed;
	atomic_t suspended;
	struct device *pm_consumers[RENKU_VENUS_MAX_PM_LINKS];
	u32 pm_link_count;
	int irq;
	bool irq_enabled;
	bool irq_wake_enabled;
	bool bar2_claimed;
	bool bar4_claimed;
};

struct renku_venus_file {
	struct renku_venus_dev *vdev;
	atomic_t last_seq;
};

static DEFINE_MUTEX(g_venus_lock);
static struct renku_venus_dev *g_venus_dev;

static void
renku_venus_dev_release(struct kref *kref)
{
	struct renku_venus_dev *vdev = container_of(kref,
		struct renku_venus_dev, refcount);

	if (vdev->pdev != NULL) {
		if (vdev->bar0_va != NULL) {
			pci_iounmap(vdev->pdev, vdev->bar0_va);
			vdev->bar0_va = NULL;
		}
		if (vdev->bar4_claimed) {
			pci_release_region(vdev->pdev, 4);
			vdev->bar4_claimed = false;
		}
		if (vdev->bar2_claimed) {
			pci_release_region(vdev->pdev, 2);
			vdev->bar2_claimed = false;
		}
		pci_disable_device(vdev->pdev);
		pci_dev_put(vdev->pdev);
		vdev->pdev = NULL;
	}
	kfree(vdev);
}

static irqreturn_t
renku_venus_isr(int irq, void *opaque)
{
	struct renku_venus_dev *vdev = opaque;

	(void)irq;
	if (atomic_read(&vdev->suspended) != 0 &&
	    atomic_read(&vdev->removed) == 0) {
		bool host_wants_suspend = (vdev->bar0_va != NULL) &&
			((ioread32(vdev->bar0_va + VENUS_REG_STATUS)
			& VENUS_STATUS_HOST_SUSPEND) != 0);
		if (!host_wants_suspend) {
			pm_wakeup_hard_event(&vdev->pdev->dev);
			pm_system_wakeup();
		}
	}
	atomic_inc(&vdev->irq_seq);
	wake_up_interruptible(&vdev->wq);
	return IRQ_HANDLED;
}

static int
renku_venus_shm_open(struct inode *inode, struct file *filp)
{
	struct renku_venus_dev *vdev;
	struct renku_venus_file *vf;

	(void)inode;
	mutex_lock(&g_venus_lock);
	vdev = g_venus_dev;
	if (vdev == NULL || atomic_read(&vdev->removed) != 0) {
		mutex_unlock(&g_venus_lock);
		return -ENODEV;
	}
	kref_get(&vdev->refcount);
	mutex_unlock(&g_venus_lock);

	vf = kzalloc(sizeof(*vf), GFP_KERNEL);
	if (vf == NULL) {
		kref_put(&vdev->refcount, renku_venus_dev_release);
		return -ENOMEM;
	}
	vf->vdev = vdev;
	atomic_set(&vf->last_seq, atomic_read(&vdev->irq_seq));
	filp->private_data = vf;
	return 0;
}

static int
renku_venus_shm_release(struct inode *inode, struct file *filp)
{
	struct renku_venus_file *vf = filp->private_data;

	(void)inode;
	if (vf != NULL) {
		kref_put(&vf->vdev->refcount, renku_venus_dev_release);
		kfree(vf);
		filp->private_data = NULL;
	}
	return 0;
}

static ssize_t
renku_venus_shm_read(struct file *filp, char __user *buf, size_t len,
	loff_t *ppos)
{
	struct renku_venus_file *vf = filp->private_data;
	struct renku_venus_dev *vdev;
	u32 last_seq;
	u32 cur_seq;

	(void)ppos;
	if (len < sizeof(u32))
		return -EINVAL;
	if (vf == NULL || vf->vdev == NULL)
		return -ENODEV;

	vdev = vf->vdev;
	if (atomic_read(&vdev->removed) != 0)
		return -ENODEV;

	last_seq = (u32)atomic_read(&vf->last_seq);
	cur_seq = (u32)atomic_read(&vdev->irq_seq);
	if (cur_seq == last_seq) {
		if ((filp->f_flags & O_NONBLOCK) != 0)
			return -EAGAIN;
		if (wait_event_interruptible(vdev->wq,
		    atomic_read(&vdev->removed) != 0 ||
		    (u32)atomic_read(&vdev->irq_seq) != last_seq) != 0)
			return -ERESTARTSYS;
		if (atomic_read(&vdev->removed) != 0)
			return -ENODEV;
		cur_seq = (u32)atomic_read(&vdev->irq_seq);
	}

	atomic_set(&vf->last_seq, (int)cur_seq);
	if (copy_to_user(buf, &cur_seq, sizeof(cur_seq)) != 0)
		return -EFAULT;
	return sizeof(cur_seq);
}

static __poll_t
renku_venus_shm_poll(struct file *filp, poll_table *wait)
{
	struct renku_venus_file *vf = filp->private_data;
	struct renku_venus_dev *vdev;
	u32 last_seq;

	if (vf == NULL || vf->vdev == NULL)
		return EPOLLERR | EPOLLHUP;

	vdev = vf->vdev;
	if (atomic_read(&vdev->removed) != 0)
		return EPOLLERR | EPOLLHUP;

	poll_wait(filp, &vdev->wq, wait);
	if (atomic_read(&vdev->removed) != 0)
		return EPOLLERR | EPOLLHUP;

	last_seq = (u32)atomic_read(&vf->last_seq);
	if ((u32)atomic_read(&vdev->irq_seq) != last_seq)
		return EPOLLIN | EPOLLRDNORM;
	return 0;
}

static int
renku_venus_shm_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct renku_venus_file *vf = filp->private_data;
	struct renku_venus_dev *vdev;
	unsigned long req_size;
	unsigned long pgoff_bytes;
	unsigned long pfn;
	int rc;

	if (vf == NULL || vf->vdev == NULL)
		return -ENODEV;
	if (vma->vm_end <= vma->vm_start)
		return -EINVAL;
	if ((vma->vm_flags & VM_SHARED) == 0)
		return -EINVAL;
	if ((vma->vm_flags & VM_EXEC) != 0)
		return -EPERM;
	vm_flags_clear(vma, VM_MAYEXEC);
	req_size = vma->vm_end - vma->vm_start;

	if (vma->vm_pgoff > (ULONG_MAX >> PAGE_SHIFT))
		return -EINVAL;
	pgoff_bytes = vma->vm_pgoff << PAGE_SHIFT;

	mutex_lock(&g_venus_lock);
	vdev = vf->vdev;
	if (atomic_read(&vdev->removed) != 0 || vdev->bar2_size == 0) {
		mutex_unlock(&g_venus_lock);
		return -ENODEV;
	}
	if (pgoff_bytes < vdev->bar2_size) {
		if (req_size > vdev->bar2_size - pgoff_bytes) {
			mutex_unlock(&g_venus_lock);
			return -EINVAL;
		}
		pfn = (vdev->bar2_phys + pgoff_bytes) >> PAGE_SHIFT;
	} else if (vdev->bar4_size > 0) {
		unsigned long bar4_off = pgoff_bytes - (unsigned long)vdev->bar2_size;
		if (bar4_off >= vdev->bar4_size ||
		    req_size > vdev->bar4_size - bar4_off) {
			mutex_unlock(&g_venus_lock);
			return -EINVAL;
		}
		pfn = (vdev->bar4_phys + bar4_off) >> PAGE_SHIFT;
	} else {
		mutex_unlock(&g_venus_lock);
		return -EINVAL;
	}

	/*
	 * Map BAR2 with hardware-coherent Write-Back (WB) caching.
	 * Standard mmap vma->vm_page_prot already uses _PAGE_CACHE_MODE_WB;
	 * explicitly clear x86 cache-mode bits where available so WB is
	 * guaranteed, and avoid ioremap() on BAR2 so x86 PAT reserves WB.
	 */
	vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
#ifdef _PAGE_CACHE_MASK
	vma->vm_page_prot = __pgprot(
		(pgprot_val(vma->vm_page_prot) & ~_PAGE_CACHE_MASK)
		| cachemode2protval(_PAGE_CACHE_MODE_WB));
#endif

	rc = remap_pfn_range(vma, vma->vm_start, pfn, req_size,
		vma->vm_page_prot);
	mutex_unlock(&g_venus_lock);
	return rc;
}

struct renku_venus_slice {
	struct renku_venus_dev *vdev;
	phys_addr_t phys_base;
	size_t size;
};

static int
renku_venus_slice_release(struct inode *inode, struct file *filp)
{
	struct renku_venus_slice *slice = filp->private_data;

	(void)inode;
	if (slice != NULL) {
		kref_put(&slice->vdev->refcount, renku_venus_dev_release);
		kfree(slice);
		filp->private_data = NULL;
	}
	return 0;
}

static loff_t
renku_venus_slice_llseek(struct file *filp, loff_t offset, int whence)
{
	struct renku_venus_slice *slice = filp->private_data;

	if (slice == NULL)
		return -ENODEV;
	return fixed_size_llseek(filp, offset, whence, (loff_t)slice->size);
}

static int
renku_venus_map_slice_vma(struct renku_venus_slice *slice,
	struct vm_area_struct *vma)
{
	struct renku_venus_dev *vdev;
	unsigned long req_size;
	unsigned long pgoff_bytes;
	unsigned long pfn;
	int rc;

	if (slice == NULL || slice->vdev == NULL)
		return -ENODEV;
	if (vma->vm_end <= vma->vm_start)
		return -EINVAL;
	if ((vma->vm_flags & VM_SHARED) == 0)
		return -EINVAL;
	if ((vma->vm_flags & VM_EXEC) != 0)
		return -EPERM;
	vm_flags_clear(vma, VM_MAYEXEC);
	req_size = vma->vm_end - vma->vm_start;

	if (vma->vm_pgoff > (ULONG_MAX >> PAGE_SHIFT))
		return -EINVAL;
	pgoff_bytes = vma->vm_pgoff << PAGE_SHIFT;
	if (pgoff_bytes >= slice->size || req_size > slice->size - pgoff_bytes)
		return -EINVAL;

	mutex_lock(&g_venus_lock);
	vdev = slice->vdev;
	if (atomic_read(&vdev->removed) != 0) {
		mutex_unlock(&g_venus_lock);
		return -ENODEV;
	}
	pfn = (slice->phys_base + pgoff_bytes) >> PAGE_SHIFT;
	vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
#ifdef _PAGE_CACHE_MASK
	vma->vm_page_prot = __pgprot(
		(pgprot_val(vma->vm_page_prot) & ~_PAGE_CACHE_MASK)
		| cachemode2protval(_PAGE_CACHE_MODE_WB));
#endif
	rc = remap_pfn_range(vma, vma->vm_start, pfn, req_size,
		vma->vm_page_prot);
	mutex_unlock(&g_venus_lock);
	return rc;
}

static int
renku_venus_slice_mmap(struct file *filp, struct vm_area_struct *vma)
{
	return renku_venus_map_slice_vma(filp->private_data, vma);
}

static const struct file_operations renku_venus_slice_fops = {
	.owner = THIS_MODULE,
	.release = renku_venus_slice_release,
	.llseek = renku_venus_slice_llseek,
	.mmap = renku_venus_slice_mmap,
};

static int
renku_venus_dmabuf_attach(struct dma_buf *dmabuf,
	struct dma_buf_attachment *attach)
{
	struct renku_venus_slice *slice = dmabuf->priv;

	(void)attach;
	if (slice == NULL || slice->vdev == NULL ||
	    atomic_read(&slice->vdev->removed) != 0)
		return -ENODEV;
	return 0;
}

static struct sg_table *
renku_venus_dmabuf_map(struct dma_buf_attachment *attach,
	enum dma_data_direction dir)
{
	struct renku_venus_slice *slice = attach->dmabuf->priv;
	struct sg_table *sgt;
	dma_addr_t addr;
	int ret;

	if (slice == NULL || slice->vdev == NULL)
		return ERR_PTR(-ENODEV);

	sgt = kzalloc(sizeof(*sgt), GFP_KERNEL);
	if (sgt == NULL)
		return ERR_PTR(-ENOMEM);

	ret = sg_alloc_table(sgt, 1, GFP_KERNEL);
	if (ret != 0) {
		kfree(sgt);
		return ERR_PTR(ret);
	}

	mutex_lock(&g_venus_lock);
	if (atomic_read(&slice->vdev->removed) != 0) {
		mutex_unlock(&g_venus_lock);
		sg_free_table(sgt);
		kfree(sgt);
		return ERR_PTR(-ENODEV);
	}
	addr = dma_map_resource(attach->dev, slice->phys_base, slice->size,
		dir, DMA_ATTR_SKIP_CPU_SYNC);
	mutex_unlock(&g_venus_lock);
	if (dma_mapping_error(attach->dev, addr)) {
		sg_free_table(sgt);
		kfree(sgt);
		return ERR_PTR(-EIO);
	}

	sg_set_page(sgt->sgl, NULL, (unsigned int)slice->size, 0);
	sg_dma_address(sgt->sgl) = addr;
	sg_dma_len(sgt->sgl) = (unsigned int)slice->size;
	return sgt;
}

static void
renku_venus_dmabuf_unmap(struct dma_buf_attachment *attach,
	struct sg_table *sgt, enum dma_data_direction dir)
{
	if (sgt->nents > 0) {
		dma_unmap_resource(attach->dev, sg_dma_address(sgt->sgl),
			sg_dma_len(sgt->sgl), dir, DMA_ATTR_SKIP_CPU_SYNC);
	}
	sg_free_table(sgt);
	kfree(sgt);
}

static void
renku_venus_dmabuf_release(struct dma_buf *dmabuf)
{
	struct renku_venus_slice *slice = dmabuf->priv;

	if (slice != NULL) {
		kref_put(&slice->vdev->refcount, renku_venus_dev_release);
		kfree(slice);
	}
}

static int
renku_venus_dmabuf_mmap(struct dma_buf *dmabuf, struct vm_area_struct *vma)
{
	return renku_venus_map_slice_vma(dmabuf->priv, vma);
}

static int
renku_venus_dmabuf_vmap(struct dma_buf *dmabuf, struct iosys_map *map)
{
	struct renku_venus_slice *slice = dmabuf->priv;
	void *vaddr;

	if (slice == NULL || slice->vdev == NULL)
		return -ENODEV;

	mutex_lock(&g_venus_lock);
	if (atomic_read(&slice->vdev->removed) != 0) {
		mutex_unlock(&g_venus_lock);
		return -ENODEV;
	}
	vaddr = memremap(slice->phys_base, slice->size, MEMREMAP_WB);
	mutex_unlock(&g_venus_lock);
	if (vaddr == NULL)
		return -ENOMEM;

	iosys_map_set_vaddr(map, vaddr);
	return 0;
}

static void
renku_venus_dmabuf_vunmap(struct dma_buf *dmabuf, struct iosys_map *map)
{
	(void)dmabuf;
	if (!iosys_map_is_null(map)) {
		memunmap(map->vaddr);
		iosys_map_clear(map);
	}
}

static int
renku_venus_dmabuf_cpu_access(struct dma_buf *dmabuf,
	enum dma_data_direction dir)
{
	struct renku_venus_slice *slice = dmabuf->priv;

	(void)dir;
	if (slice == NULL || slice->vdev == NULL ||
	    atomic_read(&slice->vdev->removed) != 0)
		return -ENODEV;
	return 0;
}

static const struct dma_buf_ops renku_venus_dmabuf_ops = {
	.attach = renku_venus_dmabuf_attach,
	.map_dma_buf = renku_venus_dmabuf_map,
	.unmap_dma_buf = renku_venus_dmabuf_unmap,
	.release = renku_venus_dmabuf_release,
	.mmap = renku_venus_dmabuf_mmap,
	.vmap = renku_venus_dmabuf_vmap,
	.vunmap = renku_venus_dmabuf_vunmap,
	.begin_cpu_access = renku_venus_dmabuf_cpu_access,
	.end_cpu_access = renku_venus_dmabuf_cpu_access,
};

static long
renku_venus_shm_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct renku_venus_file *vf = filp->private_data;
	struct renku_venus_dev *vdev;
	struct renku_venus_export_slice req;
	struct renku_venus_slice *slice;
	struct file *file;
	phys_addr_t phys_base;
	int fd;

	if (cmd == RENKU_VENUS_IOC_GET_STATUS) {
		__u32 status = 0;

		if ((filp->f_mode & FMODE_READ) == 0)
			return -EACCES;
		if (vf == NULL || vf->vdev == NULL)
			return -ENODEV;
		mutex_lock(&g_venus_lock);
		vdev = vf->vdev;
		if (atomic_read(&vdev->removed) != 0 || vdev->bar0_va == NULL) {
			mutex_unlock(&g_venus_lock);
			return -ENODEV;
		}
		status = ioread32(vdev->bar0_va + VENUS_REG_STATUS);
		mutex_unlock(&g_venus_lock);
		if (copy_to_user((void __user *)arg, &status, sizeof(status)) != 0)
			return -EFAULT;
		return 0;
	}

	if (cmd != RENKU_VENUS_IOC_EXPORT_SLICE)
		return -ENOTTY;
	if ((filp->f_mode & FMODE_WRITE) == 0)
		return -EACCES;
	if (vf == NULL || vf->vdev == NULL)
		return -ENODEV;
	if (copy_from_user(&req, (void __user *)arg, sizeof(req)) != 0)
		return -EFAULT;
	if ((req.flags & ~RENKU_VENUS_EXPORT_DMABUF) != 0 || req.size == 0 ||
	    (req.offset & (PAGE_SIZE - 1)) != 0 ||
	    (req.size & (PAGE_SIZE - 1)) != 0 ||
	    req.size > RENKU_VENUS_MAX_SHM)
		return -EINVAL;

	mutex_lock(&g_venus_lock);
	vdev = vf->vdev;
	if (atomic_read(&vdev->removed) != 0 || vdev->bar2_size == 0) {
		mutex_unlock(&g_venus_lock);
		return -ENODEV;
	}
	if (req.offset < vdev->bar2_size) {
		if (req.size > vdev->bar2_size - req.offset) {
			mutex_unlock(&g_venus_lock);
			return -EINVAL;
		}
		phys_base = vdev->bar2_phys + (phys_addr_t)req.offset;
	} else if (vdev->bar4_size > 0) {
		u64 bar4_off = req.offset - (u64)vdev->bar2_size;
		if (bar4_off >= vdev->bar4_size ||
		    req.size > vdev->bar4_size - bar4_off) {
			mutex_unlock(&g_venus_lock);
			return -EINVAL;
		}
		phys_base = vdev->bar4_phys + (phys_addr_t)bar4_off;
	} else {
		mutex_unlock(&g_venus_lock);
		return -EINVAL;
	}
	kref_get(&vdev->refcount);
	mutex_unlock(&g_venus_lock);

	slice = kzalloc(sizeof(*slice), GFP_KERNEL);
	if (slice == NULL) {
		kref_put(&vdev->refcount, renku_venus_dev_release);
		return -ENOMEM;
	}
	slice->vdev = vdev;
	slice->phys_base = phys_base;
	slice->size = (size_t)req.size;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		kref_put(&vdev->refcount, renku_venus_dev_release);
		kfree(slice);
		return fd;
	}

	if ((req.flags & RENKU_VENUS_EXPORT_DMABUF) != 0) {
		DEFINE_DMA_BUF_EXPORT_INFO(exp_info);
		struct dma_buf *dmabuf;

		exp_info.ops = &renku_venus_dmabuf_ops;
		exp_info.size = slice->size;
		exp_info.flags = O_RDWR | O_CLOEXEC;
		exp_info.priv = slice;

		dmabuf = dma_buf_export(&exp_info);
		if (IS_ERR(dmabuf)) {
			put_unused_fd(fd);
			kref_put(&vdev->refcount, renku_venus_dev_release);
			kfree(slice);
			return PTR_ERR(dmabuf);
		}

		req.fd = fd;
		if (copy_to_user((void __user *)arg, &req, sizeof(req)) != 0) {
			put_unused_fd(fd);
			dma_buf_put(dmabuf);
			return -EFAULT;
		}

		fd_install(fd, dmabuf->file);
		return 0;
	}

	file = anon_inode_getfile("renku_venus_slice", &renku_venus_slice_fops,
		slice, O_RDWR | O_CLOEXEC);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		kref_put(&vdev->refcount, renku_venus_dev_release);
		kfree(slice);
		return PTR_ERR(file);
	}

	req.fd = fd;
	if (copy_to_user((void __user *)arg, &req, sizeof(req)) != 0) {
		put_unused_fd(fd);
		fput(file);
		return -EFAULT;
	}

	fd_install(fd, file);
	return 0;
}

static const struct file_operations renku_venus_shm_fops = {
	.owner = THIS_MODULE,
	.open = renku_venus_shm_open,
	.release = renku_venus_shm_release,
	.read = renku_venus_shm_read,
	.poll = renku_venus_shm_poll,
	.mmap = renku_venus_shm_mmap,
	.unlocked_ioctl = renku_venus_shm_ioctl,
};

static int
renku_venus_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct renku_venus_dev *vdev;
	phys_addr_t bar2_phys;
	resource_size_t bar2_size;
	unsigned long bar2_flags;
	phys_addr_t bar4_phys = 0;
	resource_size_t bar4_size = 0;
	unsigned long bar4_flags;
	int rc;

	(void)id;

	rc = pci_enable_device(pdev);
	if (rc != 0)
		return rc;

	bar2_flags = pci_resource_flags(pdev, 2);
	bar2_phys = pci_resource_start(pdev, 2);
	bar2_size = pci_resource_len(pdev, 2);
	if ((bar2_flags & IORESOURCE_MEM) == 0 || bar2_phys == 0 ||
	    (bar2_phys & (PAGE_SIZE - 1)) != 0 ||
	    (bar2_size & (PAGE_SIZE - 1)) != 0 ||
	    bar2_size < PAGE_SIZE || bar2_size > RENKU_VENUS_MAX_SHM) {
		dev_err(&pdev->dev, "invalid BAR2 resource (phys=%pa size=%pa)\n",
			&bar2_phys, &bar2_size);
		pci_disable_device(pdev);
		return -EINVAL;
	}

	rc = pci_request_region(pdev, 2, "renku_venus");
	if (rc != 0) {
		dev_err(&pdev->dev, "failed to claim BAR2 region (%d)\n", rc);
		pci_disable_device(pdev);
		return rc;
	}

	bool bar4_claimed = false;
	bar4_flags = pci_resource_flags(pdev, 4);
	bar4_phys = pci_resource_start(pdev, 4);
	bar4_size = pci_resource_len(pdev, 4);
	if ((bar4_flags & IORESOURCE_MEM) == 0 || bar4_phys == 0 ||
	    (bar4_phys & (PAGE_SIZE - 1)) != 0 ||
	    (bar4_size & (PAGE_SIZE - 1)) != 0 ||
	    bar4_size < PAGE_SIZE || bar4_size > RENKU_VENUS_MAX_SHM) {
		bar4_phys = 0;
		bar4_size = 0;
	} else if (pci_request_region(pdev, 4, "renku_venus") == 0) {
		bar4_claimed = true;
	} else {
		dev_warn(&pdev->dev, "failed to claim BAR4 region; disabling BAR4\n");
		bar4_phys = 0;
		bar4_size = 0;
	}

	vdev = kzalloc(sizeof(*vdev), GFP_KERNEL);
	if (vdev == NULL) {
		if (bar4_claimed)
			pci_release_region(pdev, 4);
		pci_release_region(pdev, 2);
		pci_disable_device(pdev);
		return -ENOMEM;
	}

	kref_init(&vdev->refcount);
	vdev->pdev = pci_dev_get(pdev);
	/* BAR0 is left unclaimed so userspace transport can coexist when needed. */
	if ((pci_resource_flags(pdev, 0) & IORESOURCE_MEM) != 0 &&
	    pci_resource_len(pdev, 0) >= VENUS_REG_STATUS + sizeof(u32)) {
		vdev->bar0_va = pci_iomap(pdev, 0, VENUS_REG_STATUS + sizeof(u32));
	}
	if (vdev->bar0_va == NULL)
		dev_warn(&pdev->dev, "failed to map BAR0; S3 status ioctl unavailable\n");
	vdev->bar2_phys = bar2_phys;
	vdev->bar2_size = bar2_size;
	vdev->bar4_phys = bar4_phys;
	vdev->bar4_size = bar4_size;
	vdev->bar2_claimed = true;
	vdev->bar4_claimed = bar4_claimed;
	vdev->irq = -1;
	init_waitqueue_head(&vdev->wq);
	atomic_set(&vdev->irq_seq, 0);
	atomic_set(&vdev->removed, 0);
	atomic_set(&vdev->suspended, 0);
	vdev->misc.minor = MISC_DYNAMIC_MINOR;
	vdev->misc.name = "renku_venus_shm";
	vdev->misc.fops = &renku_venus_shm_fops;
	vdev->misc.mode = 0600;

	pci_set_master(pdev);
	if (pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_MSI) == 1) {
		int irq = pci_irq_vector(pdev, 0);
		if (request_irq(irq, renku_venus_isr, IRQF_NO_SUSPEND | IRQF_NO_THREAD,
		    "renku_venus", vdev) == 0) {
			vdev->irq = irq;
			vdev->irq_enabled = true;
		} else {
			pci_free_irq_vectors(pdev);
		}
	}

	pci_set_drvdata(pdev, vdev);
	device_init_wakeup(&pdev->dev, true);
	{
		struct pci_dev *other = NULL;

		for_each_pci_dev(other) {
			u32 cls = other->class;

			if (other == pdev)
				continue;
			if ((cls >> 16) != 0x03U && (cls >> 8) != 0x0403U)
				continue;
			if (vdev->pm_link_count >= RENKU_VENUS_MAX_PM_LINKS) {
				pci_dev_put(other);
				break;
			}
			struct device_link *link = device_link_add(&other->dev,
				&pdev->dev, DL_FLAG_STATELESS);
			if (link != NULL) {
				get_device(&other->dev);
				vdev->pm_consumers[vdev->pm_link_count++] = &other->dev;
				dev_info(&pdev->dev,
					"PM dependency link added: %s suspends before renku_venus\n",
					pci_name(other));
			}
		}
	}

	mutex_lock(&g_venus_lock);
	if (g_venus_dev != NULL) {
		mutex_unlock(&g_venus_lock);
		goto err_cleanup_links;
	}
	g_venus_dev = vdev;
	mutex_unlock(&g_venus_lock);

	rc = misc_register(&vdev->misc);
	if (rc != 0) {
		mutex_lock(&g_venus_lock);
		if (g_venus_dev == vdev)
			g_venus_dev = NULL;
		atomic_set(&vdev->removed, 1);
		mutex_unlock(&g_venus_lock);
		goto err_cleanup_links;
	}

	dev_info(&pdev->dev,
		"BAR2 SHM %llu MiB at %pa, BAR4 %llu MiB at %pa via /dev/renku_venus_shm (WB, msi_irq=%d)\n",
		(unsigned long long)(bar2_size >> 20), &bar2_phys,
		(unsigned long long)(bar4_size >> 20), &bar4_phys, vdev->irq);
	return 0;

err_cleanup_links:
	for (u32 i = 0; i < vdev->pm_link_count; i++) {
		if (vdev->pm_consumers[i] != NULL) {
			device_link_remove(vdev->pm_consumers[i], &pdev->dev);
			put_device(vdev->pm_consumers[i]);
			vdev->pm_consumers[i] = NULL;
		}
	}
	vdev->pm_link_count = 0;
	device_init_wakeup(&pdev->dev, false);
	pci_set_drvdata(pdev, NULL);
	if (vdev->irq_enabled) {
		free_irq(vdev->irq, vdev);
		pci_free_irq_vectors(pdev);
	}
	pci_clear_master(pdev);
	kref_put(&vdev->refcount, renku_venus_dev_release);
	return rc != 0 ? rc : -EBUSY;
}

static void
renku_venus_remove(struct pci_dev *pdev)
{
	struct renku_venus_dev *vdev = pci_get_drvdata(pdev);

	if (vdev != NULL) {
		for (u32 i = 0; i < vdev->pm_link_count; i++) {
			if (vdev->pm_consumers[i] != NULL) {
				device_link_remove(vdev->pm_consumers[i], &pdev->dev);
				put_device(vdev->pm_consumers[i]);
				vdev->pm_consumers[i] = NULL;
			}
		}
		vdev->pm_link_count = 0;
		device_init_wakeup(&pdev->dev, false);

		void __iomem *bar0_to_unmap;
		mutex_lock(&g_venus_lock);
		atomic_set(&vdev->removed, 1);
		bar0_to_unmap = vdev->bar0_va;
		vdev->bar0_va = NULL;
		if (g_venus_dev == vdev)
			g_venus_dev = NULL;
		mutex_unlock(&g_venus_lock);

		wake_up_interruptible_all(&vdev->wq);
		misc_deregister(&vdev->misc);
		if (bar0_to_unmap != NULL)
			pci_iounmap(pdev, bar0_to_unmap);
		if (vdev->irq_enabled) {
			free_irq(vdev->irq, vdev);
			pci_free_irq_vectors(pdev);
		}
		pci_clear_master(pdev);
		kref_put(&vdev->refcount, renku_venus_dev_release);
	}
	pci_set_drvdata(pdev, NULL);
}

#ifdef CONFIG_PM_SLEEP
static int
renku_venus_suspend_noirq(struct device *dev)
{
	struct renku_venus_dev *vdev = dev_get_drvdata(dev);

	if (vdev == NULL || atomic_read(&vdev->removed) != 0)
		return 0;
	atomic_set(&vdev->suspended, 1);
	vdev->irq_wake_enabled = false;
	if (vdev->irq_enabled && enable_irq_wake(vdev->irq) == 0)
		vdev->irq_wake_enabled = true;
	if (vdev->bar0_va != NULL) {
		iowrite32(VENUS_STATUS_GUEST_READY | VENUS_STATUS_GUEST_SUSPENDED,
			vdev->bar0_va + VENUS_REG_STATUS);
		(void)ioread32(vdev->bar0_va + VENUS_REG_STATUS);
	}
	return 0;
}

static int
renku_venus_resume_noirq(struct device *dev)
{
	struct renku_venus_dev *vdev = dev_get_drvdata(dev);

	if (vdev == NULL || atomic_read(&vdev->removed) != 0)
		return 0;
	if (vdev->irq_wake_enabled) {
		(void)disable_irq_wake(vdev->irq);
		vdev->irq_wake_enabled = false;
	}
	atomic_set(&vdev->suspended, 0);
	if (vdev->bar0_va != NULL) {
		iowrite32(VENUS_STATUS_GUEST_READY,
			vdev->bar0_va + VENUS_REG_STATUS);
		(void)ioread32(vdev->bar0_va + VENUS_REG_STATUS);
	}
	return 0;
}

static const struct dev_pm_ops renku_venus_pm_ops = {
	.suspend_noirq = renku_venus_suspend_noirq,
	.resume_noirq = renku_venus_resume_noirq,
};
#endif

static const struct pci_device_id renku_venus_ids[] = {
	{ PCI_DEVICE(RENKU_VENUS_VENDOR_ID, RENKU_VENUS_DEVICE_ID) },
	{ 0, }
};
MODULE_DEVICE_TABLE(pci, renku_venus_ids);

static struct pci_driver renku_venus_driver = {
	.name = "renku_venus",
	.id_table = renku_venus_ids,
	.probe = renku_venus_probe,
	.remove = renku_venus_remove,
#ifdef CONFIG_PM_SLEEP
	.driver = {
		.pm = &renku_venus_pm_ops,
	},
#endif
};

module_pci_driver(renku_venus_driver);

MODULE_IMPORT_NS("DMA_BUF");
MODULE_AUTHOR("RenkuOS Contributors");
MODULE_DESCRIPTION("RenkuOS Reverse-Venus PCI BAR2 Write-Back SHM driver");
MODULE_LICENSE("Dual MIT/GPL");
